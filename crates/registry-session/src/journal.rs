// SPDX-License-Identifier: Apache-2.0

//! The minimized audit stream for sign-in, sign-out and service function
//! calls. It names people and the sign-in clients only by keyed pseudonyms,
//! and never holds a token, a call pass, a cookie, a state value, a path, a
//! query or a network address. The gateway check writes nothing for a module
//! or page call: only a session's start and its ends are recorded, and for a
//! function call, its admission or a refusal of a known caller, each swap
//! presented with a live pass, and the pass's end. A product path appears
//! only as its route value, with every segment that could name a record
//! replaced.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use registry_platform_audit::{
    AuditEntry, AuditError, AuditKeyHasher, AuditRequest, AuditUnavailable, AuditWriter,
};
use serde_json::{json, Map, Value};

use time::format_description::FormatItem;
use time::macros::format_description;
use time::OffsetDateTime;

use crate::clock::Clock;
use crate::pass::{EndedPass, RunCorrelation};
use crate::route_value::route_value;

/// Opens a writer over the configured audit destination again, after the one
/// in use stopped.
pub type OpenWriter = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<AuditWriter, AuditError>> + Send>> + Send + Sync,
>;

/// The least time between two attempts to reopen a stopped writer, so a
/// flood of calls does not hammer a failing destination.
const REOPEN_INTERVAL: Duration = Duration::from_secs(1);

/// Why a record could not be written. Either way the operation it audits
/// must not go ahead.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error(transparent)]
    Unavailable(#[from] AuditUnavailable),
    #[error("the operating system random source failed")]
    Random,
    #[error("the kind of sign-in has no audit client")]
    UnknownKind,
    #[error("the audit journal is not ready")]
    NotReady,
    #[error("a journal timestamp could not be written")]
    Time,
    #[error("public calls use the aggregate journal")]
    PublicCall,
}

const AUDIT_SCHEMA: &str = "registry-session-audit/v1";
const PRINCIPAL_CLASS: &str = "session-principal-v1";
const CLIENT_CLASS: &str = "session-client-v1";

#[derive(Clone, Copy, Debug)]
pub enum Action {
    SignIn,
    SignOut,
    /// A renewal the issuer refused ended the session.
    SessionEnded,
    /// A page's call to a service function was admitted and given a pass.
    FunctionAdmit,
    /// A function's host presented its live pass for the person's token to
    /// one module.
    FunctionSwap,
    /// Casework presented a bearer indexed for a person's session.
    SourceSwap,
    /// A function call's pass ended.
    FunctionEnd,
    /// A service identity acquired a token for a module audience.
    ServiceToken,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::SignOut => "sign-out",
            Self::SessionEnded => "session-ended",
            Self::FunctionAdmit => "function-admit",
            Self::FunctionSwap => "function-swap",
            Self::SourceSwap => "source-swap",
            Self::FunctionEnd => "function-end",
            Self::ServiceToken => "service-token",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    Ok,
    Refused,
    /// A sign-out ended the session but the issuer did not confirm every
    /// revocation.
    RevocationFailed,
    /// A function call was refused: no pass could be minted now.
    Busy,
    /// A swap was refused: the service could not decide it now.
    Unavailable,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::RevocationFailed => "revocation-failed",
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A pseudonym could not be derived.
#[derive(Debug)]
pub struct PseudonymError;

pub struct Journal {
    /// The writer in use, `None` after a reopen failed. No other holder keeps
    /// it beyond one entry, so taking it out of here and dropping it releases
    /// the destination, a file's single-writer lock included, once the
    /// entries begun on it settle.
    writer: Mutex<Option<AuditWriter>>,
    reopen: Option<Reopen>,
    /// When the first write of the current fault failed, until the entry
    /// that records the gap is written.
    fault: Fault,
    hasher: AuditKeyHasher,
    issuer: String,
    /// The pseudonym of each kind's client at the issuer.
    clients: HashMap<String, String>,
}

/// When the journal's current fault began, shared with the operations begun
/// on it so a failed response notes it too.
#[derive(Clone, Default)]
struct Fault(Arc<Mutex<Option<OffsetDateTime>>>);

impl Fault {
    fn slot(&self) -> MutexGuard<'_, Option<OffsetDateTime>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Note that a write failed now, unless a fault is already noted.
    fn note(&self) {
        self.slot().get_or_insert_with(OffsetDateTime::now_utc);
    }

    /// When the current fault began, noted now when nothing was.
    fn began(&self) -> OffsetDateTime {
        *self.slot().get_or_insert_with(OffsetDateTime::now_utc)
    }

    /// The gap is recorded: the next failure begins another fault.
    fn close(&self) {
        *self.slot() = None;
    }
}

/// The time format of the audit writer's own `time` member.
const ENTRY_TIME: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// How a journal opens its destination again after its writer stopped.
struct Reopen {
    open: OpenWriter,
    clock: Arc<dyn Clock>,
    /// When the last attempt started. Held through an attempt, so one runs
    /// at a time.
    last: tokio::sync::Mutex<Option<Instant>>,
}

/// One accepted request entry whose terminal response is still owed.
#[must_use = "dropping an audit operation records an unfinished outcome"]
pub struct Operation {
    request: AuditRequest,
    action: Action,
    sign_in: Option<(String, String)>,
    person: Option<String>,
    call: Map<String, Value>,
    fault: Fault,
}

/// What a function call record names beside the person: the function, the
/// call id, the door and the caller, and for a swap the module and the route
/// value. Never a path, a query, a token or a pass.
#[derive(Clone, Debug)]
pub struct CallFacts(Map<String, Value>);

impl CallFacts {
    /// A person's call to `function` from a page, at the cookie door.
    #[must_use]
    pub fn admission(function: &str, call_id: &str, declaration: &str) -> Self {
        Self::call(function, call_id, "cookie")
            .with("via", "page")
            .with("declarationDigest", declaration)
    }

    pub(crate) fn machine_admission(
        function: &str,
        call_id: &str,
        via: &str,
        declaration: &str,
    ) -> Self {
        Self::call(function, call_id, "machine")
            .with("via", via)
            .with("declarationDigest", declaration)
    }

    pub(crate) fn run(self, run: &RunCorrelation) -> Self {
        self.with("runId", run.id.as_str())
            .with("runStep", run.step.as_str())
            .with("runAttempt", run.attempt)
    }

    pub(crate) fn service_role(self, role: Option<&str>) -> Self {
        match role {
            Some(role) => self.with("serviceRole", role),
            None => self,
        }
    }

    /// A swap presented at the pass door with a live pass of a person's call.
    #[must_use]
    pub fn swap(function: &str, call_id: &str) -> Self {
        Self::call(function, call_id, "pass")
    }

    /// A BReg source read at the review door, which has no function call id.
    #[must_use]
    pub fn source_swap() -> Self {
        Self(Map::new())
            .with("door", "review")
            .with("callerKind", "person")
    }

    pub(crate) fn credential_withheld_for(self, authorization: &str) -> Self {
        self.with("credentialWithheldFor", authorization)
    }

    /// The end of a person's call admitted at the cookie door.
    #[must_use]
    pub fn end(ended: &EndedPass) -> Self {
        let swaps: Map<String, Value> = ended
            .swaps
            .iter()
            .map(|(module, counts)| {
                (
                    module.clone(),
                    json!({"ok": counts.ok, "refused": counts.refused}),
                )
            })
            .collect();
        let door = match ended.holder {
            crate::pass::PassHolder::Person { .. } => "cookie",
            crate::pass::PassHolder::Service { .. } => "machine",
            crate::pass::PassHolder::Public { .. } => return Self(Map::new()),
        };
        let mut facts = Self::call(&ended.function, &ended.call_id, door)
            .with("ended", ended.ended.as_str())
            .with("swaps", swaps);
        if let crate::pass::PassHolder::Service { run, .. } = &ended.holder {
            facts = match run {
                Some(run) => facts.with("via", "coordinator").run(run),
                None => facts.with("via", "machine"),
            };
        }
        if let Some(status) = ended.status {
            facts = facts.with("status", status);
        }
        facts.bundle_digest(ended.bundle_digest.as_deref())
    }

    fn call(function: &str, call_id: &str, door: &str) -> Self {
        Self(Map::new())
            .with("function", function)
            .with("callId", call_id)
            .with("door", door)
            .with("callerKind", "person")
    }

    fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.0.insert(key.to_owned(), value.into());
        self
    }

    /// The authority a swap acts under.
    #[must_use]
    pub fn authority(self, authority: &str) -> Self {
        self.with("authority", authority)
    }

    /// The module a swap reaches, and the kind of product it declares.
    #[must_use]
    pub fn module(self, module: &str, product: Option<&str>) -> Self {
        let facts = self.with("module", module);
        match product {
            Some(product) => facts.with("product", product),
            None => facts,
        }
    }

    /// The route value of `path`, the product path below the door's prefix
    /// without its query.
    #[must_use]
    pub fn route(self, path: &str) -> Self {
        self.with("route", route_value(path))
    }

    /// `read` for a GET or a HEAD, `write` for any other method.
    #[must_use]
    pub fn method_class(self, read: bool) -> Self {
        self.with("methodClass", if read { "read" } else { "write" })
    }

    /// The bundle digest the binding sent, when it sent one.
    #[must_use]
    pub fn bundle_digest(self, digest: Option<&str>) -> Self {
        match digest {
            Some(digest) => self.with("bundleDigest", digest),
            None => self,
        }
    }
}

impl Journal {
    /// `clients` pairs each kind of sign-in with its client identifier at
    /// `issuer`.
    pub fn new<'a>(
        writer: AuditWriter,
        hasher: AuditKeyHasher,
        issuer: &str,
        clients: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, PseudonymError> {
        let clients = clients
            .into_iter()
            .map(|(kind, client_id)| {
                pseudonym(&hasher, CLIENT_CLASS, &json!([issuer, client_id]))
                    .map(|client| (kind.to_owned(), client))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            writer: Mutex::new(Some(writer)),
            reopen: None,
            fault: Fault::default(),
            hasher,
            issuer: issuer.to_owned(),
            clients,
        })
    }

    /// The stable pseudonym of one person at the issuer.
    pub fn person(&self, subject: &str) -> Result<String, PseudonymError> {
        self.person_at(&self.issuer, subject)
    }

    /// The stable pseudonym of one person at `issuer`.
    pub fn person_at(&self, issuer: &str, subject: &str) -> Result<String, PseudonymError> {
        pseudonym(&self.hasher, PRINCIPAL_CLASS, &json!([issuer, subject]))
    }

    /// Record the end of a session after its authority has been removed.
    pub(crate) async fn session_ended(&self, issuer: &str, subject: &str, kind: &str) {
        let Ok(person) = self.person_at(issuer, subject) else {
            tracing::error!("a person pseudonym could not be derived");
            return;
        };
        if let Err(error) = self
            .record(Action::SessionEnded, kind, Some(&person), Outcome::Ok)
            .await
        {
            tracing::error!(%error, "a session end could not be audited");
        }
    }

    pub(crate) fn client(&self, client: &str) -> Result<String, PseudonymError> {
        pseudonym(&self.hasher, CLIENT_CLASS, &json!([self.issuer, client]))
    }

    /// Record an operation before issuer I/O starts. The terminal response is
    /// owed through [`Operation::finish`].
    pub async fn begin(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
    ) -> Result<Operation, JournalError> {
        self.begin_with(action, Some(kind), person, Map::new())
            .await
    }

    async fn begin_with(
        &self,
        action: Action,
        kind: Option<&str>,
        person: Option<&str>,
        call: Map<String, Value>,
    ) -> Result<Operation, JournalError> {
        let sign_in = kind
            .map(|kind| {
                let client = self.clients.get(kind).ok_or(JournalError::UnknownKind)?;
                Ok::<_, JournalError>((kind.to_owned(), client.clone()))
            })
            .transpose()?;
        let person = person.map(str::to_owned);
        let writer = self.writer().await.ok_or(JournalError::NotReady)?;
        let correlation = crate::store::random_token().map_err(|_| JournalError::Random)?;
        let request = match writer
            .begin(
                AUDIT_SCHEMA,
                correlation,
                record(action, None, sign_in.as_ref(), person.as_deref(), &call),
                record(
                    action,
                    Some("unfinished"),
                    sign_in.as_ref(),
                    person.as_deref(),
                    &call,
                ),
            )
            .await
        {
            Ok(request) => request,
            Err(error) => {
                self.fault.note();
                return Err(error.into());
            }
        };
        Ok(Operation {
            request,
            fault: self.fault.clone(),
            action,
            sign_in,
            person,
            call,
        })
    }

    /// Record one operation that has no I/O to wait for.
    pub async fn record(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
        outcome: Outcome,
    ) -> Result<(), JournalError> {
        self.begin(action, kind, person)
            .await?
            .finish(outcome, None)
            .await
    }

    /// Record one step of a function call, both halves written before it
    /// returns, so a step the journal cannot hold does not go ahead. A step
    /// whose `outcome` is not ok names its `reason`, the suffix of the
    /// problem code it was answered with.
    pub async fn record_call(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
        call: CallFacts,
        outcome: Outcome,
        reason: Option<&str>,
    ) -> Result<(), JournalError> {
        self.begin_with(action, Some(kind), person, call.0)
            .await?
            .respond(outcome, reason, None)
            .await
            .map(drop)
    }

    /// Record an index hit even when no single live person can be named.
    pub(crate) async fn record_source_swap(
        &self,
        kind: Option<&str>,
        person: Option<&str>,
        call: CallFacts,
        outcome: Outcome,
        reason: Option<&str>,
    ) -> Result<String, JournalError> {
        self.begin_with(Action::SourceSwap, kind, person, call.0)
            .await?
            .respond(outcome, reason, None)
            .await
    }

    /// Record the end of a call's pass.
    pub async fn record_end(&self, ended: &EndedPass) -> Result<(), JournalError> {
        self.record_holder(
            Action::FunctionEnd,
            &ended.holder,
            CallFacts::end(ended),
            Outcome::Ok,
            None,
        )
        .await
        .map(drop)
    }

    pub(crate) async fn record_public_count(
        &self,
        record: &crate::public_calls::PublicCount<'_>,
    ) -> Result<(), JournalError> {
        let writer = self.writer().await.ok_or(JournalError::NotReady)?;
        let correlation = crate::store::random_token().map_err(|_| JournalError::Random)?;
        let entry = AuditEntry::response(
            "registry-session-public-audit/v1",
            correlation,
            json!(record),
        );
        if let Err(error) = writer.append(entry).await {
            self.fault.note();
            return Err(error.into());
        }
        Ok(())
    }

    pub(crate) async fn record_holder(
        &self,
        action: Action,
        holder: &crate::pass::PassHolder,
        facts: CallFacts,
        outcome: Outcome,
        reason: Option<&str>,
    ) -> Result<String, JournalError> {
        use crate::pass::PassHolder;
        match holder {
            PassHolder::Person {
                kind, principal, ..
            } => {
                self.begin_with(action, Some(kind), Some(principal), facts.0)
                    .await?
                    .respond(outcome, reason, None)
                    .await
            }
            PassHolder::Service { client, role, .. } => {
                let facts = facts
                    .with("callerKind", "service")
                    .with("clientPseudonym", client.as_str());
                let facts = match (action, role) {
                    (Action::FunctionAdmit, Some(role)) => facts.with("callerRole", role.as_str()),
                    _ => facts,
                };
                self.begin_with(action, None, None, facts.0)
                    .await?
                    .respond(outcome, reason, None)
                    .await
            }
            PassHolder::Public { .. } => Err(JournalError::PublicCall),
        }
    }

    pub(crate) async fn record_service_token(
        &self,
        role: &str,
        audience: &str,
        expires_at: OffsetDateTime,
    ) -> Result<(), JournalError> {
        let expires_at = expires_at
            .format(ENTRY_TIME)
            .map_err(|_| JournalError::Time)?;
        let facts = CallFacts(Map::new())
            .with("serviceRole", role)
            .with("audience", audience)
            .with("expiresAt", expires_at);
        self.begin_with(Action::ServiceToken, None, None, facts.0)
            .await?
            .respond(Outcome::Ok, None, None)
            .await
            .map(drop)
    }

    /// Reopen the destination through `open` once the writer in use stops,
    /// at most once a second by `clock`. Without it a stopped writer stays
    /// stopped until the process restarts.
    #[must_use]
    pub fn with_reopen(mut self, open: OpenWriter, clock: Arc<dyn Clock>) -> Self {
        self.reopen = Some(Reopen {
            open,
            clock,
            last: tokio::sync::Mutex::new(None),
        });
        self
    }

    /// Whether the journal can take an entry, reopening a stopped writer
    /// when an attempt is due.
    pub async fn ready(&self) -> bool {
        self.writer().await.is_some()
    }

    /// The journal's state as readiness names it: `ready`, or `unavailable`
    /// while a fault refuses audited calls.
    pub async fn state(&self) -> &'static str {
        if self.ready().await {
            "ready"
        } else {
            "unavailable"
        }
    }

    fn slot(&self) -> MutexGuard<'_, Option<AuditWriter>> {
        // The slot holds a whole writer or none at every step, so a panic
        // elsewhere leaves nothing half-written in it.
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The writer in use when it is ready, or one opened again after it
    /// stopped. `None` refuses the entry.
    async fn writer(&self) -> Option<AuditWriter> {
        let current = self.slot().clone();
        if let Some(writer) = current {
            if writer.ready().await {
                return Some(writer);
            }
            self.fault.note();
        }
        self.reopen().await
    }

    /// Drop the stopped writer and open the destination again, at most once
    /// per [`REOPEN_INTERVAL`]. A call that finds an attempt running, or one
    /// started within the interval, is refused rather than kept waiting.
    async fn reopen(&self) -> Option<AuditWriter> {
        let reopen = self.reopen.as_ref()?;
        let mut last = reopen.last.try_lock().ok()?;
        // The attempt that just ended may have reopened it.
        let current = self.slot().clone();
        if let Some(writer) = current {
            if writer.ready().await {
                return Some(writer);
            }
        }
        let now = reopen.clock.now();
        if last.is_some_and(|at| now.saturating_duration_since(at) < REOPEN_INTERVAL) {
            return None;
        }
        *last = Some(now);
        let stopped = self.slot().take();
        if let Some(stopped) = stopped {
            // Dropping the last handle to a writer may write what it still
            // queues, or wait on a stream's thread, so it runs off the
            // runtime's threads, and before the new writer asks for the lock
            // the stopped one holds.
            if let Err(error) = tokio::task::spawn_blocking(move || drop(stopped)).await {
                tracing::error!(%error, "the stopped audit writer could not be closed");
            }
        }
        match (reopen.open)().await {
            Ok(writer) => {
                // The first entry on the reopened writer records the gap,
                // before the writer is in the slot for any call's entry.
                if let Err(error) = self.record_resumed(&writer).await {
                    tracing::error!(
                        %error,
                        "the audit journal was reopened but could not record the gap; audited \
                         calls stay refused"
                    );
                    if let Err(error) = tokio::task::spawn_blocking(move || drop(writer)).await {
                        tracing::error!(%error, "the reopened audit writer could not be closed");
                    }
                    return None;
                }
                self.fault.close();
                *self.slot() = Some(writer.clone());
                tracing::warn!(
                    "the audit journal was reopened after its writer stopped; audited calls go ahead again"
                );
                Some(writer)
            }
            Err(error) => {
                tracing::error!(
                    reason = %reopen_failure(&error),
                    "the audit journal could not be reopened; audited calls stay refused"
                );
                None
            }
        }
    }
}

impl Journal {
    /// Write the entry that records a gap in the journal: when its first
    /// failed write happened. The entry's own time closes the gap.
    async fn record_resumed(&self, writer: &AuditWriter) -> Result<(), JournalError> {
        let began = self
            .fault
            .began()
            .format(ENTRY_TIME)
            .map_err(|_| JournalError::Time)?;
        let entry = |outcome: Option<&str>| {
            let mut record = json!({
                "event": "session",
                "action": RESUMED_ACTION,
                "faultBegan": began,
            });
            if let Some(outcome) = outcome {
                record["outcome"] = Value::from(outcome);
            }
            record
        };
        let correlation = crate::store::random_token().map_err(|_| JournalError::Random)?;
        writer
            .begin(
                AUDIT_SCHEMA,
                correlation,
                entry(None),
                entry(Some("unfinished")),
            )
            .await?
            .finish(entry(Some("ok")))
            .await?;
        Ok(())
    }
}

/// The action of the entry that records a gap in the journal.
const RESUMED_ACTION: &str = "journal-resumed";

/// Why a reopen failed, in words that name no path or secret.
fn reopen_failure(error: &AuditError) -> String {
    match error {
        AuditError::SinkLocked { .. } => "the audit file's single-writer lock is still held, \
            by an entry still being written through the stopped writer or by another process"
            .to_owned(),
        other => other.operator_description(),
    }
}

impl Operation {
    /// Append the terminal response before the protected result is released.
    /// `person` supplies the principal learned during sign-in.
    pub async fn finish(self, outcome: Outcome, person: Option<&str>) -> Result<(), JournalError> {
        self.respond(outcome, None, person).await.map(drop)
    }

    async fn respond(
        self,
        outcome: Outcome,
        reason: Option<&str>,
        person: Option<&str>,
    ) -> Result<String, JournalError> {
        let person = person.or(self.person.as_deref());
        let mut response = record(
            self.action,
            Some(outcome.as_str()),
            self.sign_in.as_ref(),
            person,
            &self.call,
        );
        if let Some(reason) = reason {
            response["reason"] = Value::from(reason);
        }
        let correlation = self.request.correlation().to_owned();
        let fault = self.fault;
        self.request
            .finish(response)
            .await
            .map(|()| correlation)
            .map_err(|error| {
                fault.note();
                JournalError::from(error)
            })
    }
}

fn record(
    action: Action,
    outcome: Option<&str>,
    sign_in: Option<&(String, String)>,
    person: Option<&str>,
    call: &Map<String, Value>,
) -> Value {
    let mut record = json!({
        "event": "session",
        "action": action.as_str(),
    });
    if let Some((kind, client)) = sign_in {
        record["signIn"] = Value::from(kind.as_str());
        record["clientPseudonym"] = Value::from(client.as_str());
    }
    if let Some(outcome) = outcome {
        record["outcome"] = Value::from(outcome);
    }
    if let Some(person) = person {
        record["principalPseudonym"] = Value::from(person);
    }
    for (key, value) in call {
        record[key] = value.clone();
    }
    record
}

fn pseudonym(
    hasher: &AuditKeyHasher,
    class: &str,
    input: &Value,
) -> Result<String, PseudonymError> {
    hasher
        .audit_reference_hash(class, "", &input.to_string())
        .map_err(|_| PseudonymError)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use registry_platform_audit::{AuditDestination, AuditProfile, FileDestination};

    use super::*;
    use crate::clock::ManualClock;

    /// An audit sink a test can read, and make fail and heal.
    #[derive(Clone, Default)]
    struct Lines {
        lines: Arc<Mutex<Vec<u8>>>,
        failing: Arc<AtomicBool>,
    }

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("the audit sink is down"));
            }
            self.lines.lock().expect("lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        fn entries(&self) -> Vec<Value> {
            let text = String::from_utf8(self.lines.lock().expect("lines").clone()).expect("utf-8");
            text.lines()
                .map(|line| serde_json::from_str(line).expect("json line"))
                .collect()
        }

        fn fail(&self) {
            self.failing.store(true, Ordering::SeqCst);
        }

        fn heal(&self) {
            self.failing.store(false, Ordering::SeqCst);
        }

        /// A factory that hands out a fresh writer over this sink, counting
        /// each writer it opens.
        fn reopener(&self, opened: &Arc<AtomicUsize>) -> OpenWriter {
            let lines = self.clone();
            let opened = opened.clone();
            Arc::new(move || {
                opened.fetch_add(1, Ordering::SeqCst);
                let writer = AuditWriter::from_line_sink_without_posture(Box::new(lines.clone()));
                Box::pin(async move { Ok(writer) })
            })
        }
    }

    fn facts(call_id: &str) -> CallFacts {
        CallFacts::admission("renew", call_id, &"d".repeat(64))
    }

    fn journal_over(writer: AuditWriter) -> Journal {
        Journal::new(
            writer,
            AuditProfile::unkeyed_dev_only().key_hasher(),
            "https://issuer.example",
            [("citizen", "citizen-app")],
        )
        .expect("journal")
    }

    fn journal(lines: &Lines) -> (Journal, AuditWriter) {
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(lines.clone()));
        let journal = Journal::new(
            writer.clone(),
            AuditProfile::unkeyed_dev_only().key_hasher(),
            "https://issuer.example",
            [("citizen", "citizen-app")],
        )
        .expect("journal");
        (journal, writer)
    }

    #[tokio::test]
    async fn a_cancelled_operation_gets_a_minimized_unfinished_response() {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let operation = journal
            .begin(Action::SignIn, "citizen", Some("person-pseudonym"))
            .await
            .expect("begin");

        drop(operation);
        writer.wait_for_detached_entries();

        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"]["outcome"], "unfinished");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        for entry in &entries {
            let record = entry["record"].as_object().expect("record");
            assert!(record.keys().all(|key| matches!(
                key.as_str(),
                "event"
                    | "action"
                    | "outcome"
                    | "signIn"
                    | "clientPseudonym"
                    | "principalPseudonym"
            )));
        }
    }

    /// The keys a function call record may carry: nothing that names a
    /// path, a query, a token, a pass or a record.
    const CALL_KEYS: [&str; 27] = [
        "event",
        "action",
        "outcome",
        "reason",
        "signIn",
        "clientPseudonym",
        "principalPseudonym",
        "function",
        "callId",
        "door",
        "callerKind",
        "callerRole",
        "serviceRole",
        "via",
        "runId",
        "runStep",
        "runAttempt",
        "authority",
        "module",
        "product",
        "route",
        "methodClass",
        "bundleDigest",
        "declarationDigest",
        "ended",
        "swaps",
        "status",
    ];

    #[tokio::test]
    async fn call_records_carry_their_fields_and_nothing_else() {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let digest = "a".repeat(64);
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                Some("person-pseudonym"),
                CallFacts::admission("renew", "call-1", &digest),
                Outcome::Ok,
                None,
            )
            .await
            .expect("admission");
        journal
            .record_call(
                Action::FunctionSwap,
                "citizen",
                Some("person-pseudonym"),
                CallFacts::swap("renew", "call-1")
                    .authority("caller")
                    .module("breg", Some("breg"))
                    .route("/records/bn-20261")
                    .method_class(false)
                    .bundle_digest(Some(&digest)),
                Outcome::Refused,
                Some("refused"),
            )
            .await
            .expect("swap");
        journal
            .record_end(&EndedPass {
                function: "renew".to_owned(),
                call_id: "call-1".to_owned(),
                holder: crate::pass::PassHolder::Person {
                    session: crate::store::SessionKey::of_cookie("fixture"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                ended: crate::pass::Ended::Released,
                swaps: vec![(
                    "breg".to_owned(),
                    crate::pass::SwapCounts { ok: 2, refused: 1 },
                )],
                status: Some(201),
                bundle_digest: None,
                product_refused: false,
            })
            .await
            .expect("end");
        writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 6, "{entries:?}");
        let records: Vec<&Value> = entries.iter().map(|entry| &entry["record"]).collect();
        let without_identity = |record: &Value| {
            let mut record = record.clone();
            let object = record.as_object_mut().expect("record");
            assert!(object.remove("clientPseudonym").is_some());
            assert_eq!(
                object.remove("principalPseudonym"),
                Some(Value::from("person-pseudonym"))
            );
            record
        };
        assert_eq!(
            without_identity(records[1]),
            json!({
                "event": "session", "action": "function-admit", "outcome": "ok",
                "signIn": "citizen", "function": "renew", "callId": "call-1",
                "door": "cookie", "callerKind": "person", "via": "page",
                "declarationDigest": digest,
            })
        );
        assert_eq!(
            without_identity(records[3]),
            json!({
                "event": "session", "action": "function-swap", "outcome": "refused",
                "reason": "refused", "signIn": "citizen", "function": "renew",
                "callId": "call-1", "door": "pass", "callerKind": "person",
                "authority": "caller", "module": "breg", "product": "breg",
                "route": "/records/{id}", "methodClass": "write", "bundleDigest": digest,
            })
        );
        assert_eq!(
            without_identity(records[5]),
            json!({
                "event": "session", "action": "function-end", "outcome": "ok",
                "signIn": "citizen", "function": "renew", "callId": "call-1",
                "door": "cookie", "callerKind": "person", "ended": "released",
                "swaps": {"breg": {"ok": 2, "refused": 1}}, "status": 201,
            })
        );
        // The request halves carry no outcome and no reason.
        for request in [records[0], records[2], records[4]] {
            assert!(request.get("outcome").is_none(), "{request}");
            assert!(request.get("reason").is_none(), "{request}");
        }
        for record in records {
            let record = record.as_object().expect("record");
            assert!(
                record.keys().all(|key| CALL_KEYS.contains(&key.as_str())),
                "{record:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_person_appears_only_as_a_pseudonym() {
        let lines = Lines::default();
        let (journal, _writer) = journal(&lines);
        let person = journal.person("subject-canary").expect("pseudonym");
        assert_ne!(person, "subject-canary");
        journal
            .record(
                Action::SessionEnded,
                "citizen",
                Some(&person),
                Outcome::Refused,
            )
            .await
            .expect("record");
        let text = format!("{:?}", lines.entries());
        assert!(!text.contains("subject-canary"));
        assert!(text.contains(&person));
        assert!(text.contains("session-ended"));
    }

    /// A writer that stopped is replaced by one the factory opens, and the
    /// next call is recorded, with no restart.
    #[tokio::test]
    async fn a_journal_records_again_once_its_destination_heals() {
        let lines = Lines::default();
        let opened = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(ManualClock::new());
        let journal = journal_over(AuditWriter::from_line_sink_without_posture(Box::new(
            lines.clone(),
        )))
        .with_reopen(lines.reopener(&opened), clock.clone());

        lines.fail();
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("down"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("the sink is down");
        // The writer that stopped is replaced, and the new one finds the sink
        // still down.
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("still"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("the sink is still down");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        lines.heal();
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("early"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("no second attempt within the second");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(1));
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("healed"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("recorded after the sink healed");
        assert!(journal.ready().await);

        // The gap is recorded first, then the call.
        let entries = lines.entries();
        assert_eq!(entries.len(), 4, "{entries:?}");
        assert!(entries[..2]
            .iter()
            .all(|entry| entry["record"]["action"] == "journal-resumed"));
        assert!(entries[2..]
            .iter()
            .all(|entry| entry["record"]["callId"] == "healed"));
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    /// A flood of calls while the destination stays down opens at most one
    /// writer a second.
    /// The first entry a reopened journal writes records the gap: when the
    /// first write failed. No call's entry comes before it.
    #[tokio::test]
    async fn the_first_entry_after_a_recovery_records_when_the_fault_began() {
        let lines = Lines::default();
        let opened = Arc::new(AtomicUsize::new(0));
        let clock = Arc::new(ManualClock::new());
        let journal = journal_over(AuditWriter::from_line_sink_without_posture(Box::new(
            lines.clone(),
        )))
        .with_reopen(lines.reopener(&opened), clock.clone());
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("first"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("written");
        let before = lines.entries().len();
        lines.fail();
        let failed_at = time::OffsetDateTime::now_utc();
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("lost"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("the sink is down");
        assert!(!journal.ready().await);
        assert_eq!(journal.state().await, "unavailable");

        // A reopened writer whose first entry cannot be written is not used.
        clock.advance(Duration::from_secs(1));
        assert!(!journal.ready().await);
        assert_eq!(opened.load(Ordering::SeqCst), 2);

        lines.heal();
        clock.advance(Duration::from_secs(1));
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("next"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("written after the recovery");
        assert_eq!(journal.state().await, "ready");
        let after: Vec<Value> = lines.entries().split_off(before);
        let actions: Vec<(&str, &str)> = after
            .iter()
            .map(|entry| {
                (
                    entry["phase"].as_str().expect("phase"),
                    entry["record"]["action"].as_str().expect("action"),
                )
            })
            .collect();
        assert_eq!(
            actions,
            [
                ("request", "journal-resumed"),
                ("response", "journal-resumed"),
                ("request", "function-admit"),
                ("response", "function-admit"),
            ],
            "{after:?}"
        );
        let resumed = &after[1]["record"];
        let mut keys: Vec<&str> = resumed
            .as_object()
            .expect("record")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["action", "event", "faultBegan", "outcome"],
            "{resumed}"
        );
        assert_eq!(resumed["outcome"], "ok");
        let rfc3339 = &time::format_description::well_known::Rfc3339;
        let began =
            time::OffsetDateTime::parse(resumed["faultBegan"].as_str().expect("text"), rfc3339)
                .expect("RFC 3339");
        assert!(resumed["faultBegan"].as_str().expect("text").ends_with('Z'));
        assert!(
            began >= failed_at - Duration::from_millis(1),
            "{began} {failed_at}"
        );
        let closed = time::OffsetDateTime::parse(after[1]["time"].as_str().expect("time"), rfc3339)
            .expect("time");
        assert!(began <= closed);
        // One gap, one entry.
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("later"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("written");
        let resumed = lines
            .entries()
            .iter()
            .filter(|entry| entry["record"]["action"] == "journal-resumed")
            .count();
        assert_eq!(resumed, 2);
    }

    #[tokio::test]
    async fn a_stopped_writer_is_reopened_at_most_once_a_second() {
        let lines = Lines::default();
        let attempts = Arc::new(AtomicUsize::new(0));
        let down = Arc::new(AtomicBool::new(true));
        let open: OpenWriter = {
            let attempts = attempts.clone();
            let down = down.clone();
            let lines = lines.clone();
            Arc::new(move || {
                attempts.fetch_add(1, Ordering::SeqCst);
                let opened = if down.load(Ordering::SeqCst) {
                    Err(AuditError::Io(std::io::Error::other("the disk is down")))
                } else {
                    Ok(AuditWriter::from_line_sink_without_posture(Box::new(
                        lines.clone(),
                    )))
                };
                Box::pin(async move { opened })
            })
        };
        let clock = Arc::new(ManualClock::new());
        let journal = journal_over(AuditWriter::from_line_sink_without_posture(Box::new(
            lines.clone(),
        )))
        .with_reopen(open, clock.clone());
        lines.fail();
        journal
            .record(Action::SignIn, "citizen", None, Outcome::Ok)
            .await
            .expect_err("the sink is down");
        lines.heal();

        for _ in 0..10 {
            assert!(!journal.ready().await);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_millis(999));
        assert!(!journal.ready().await);
        journal
            .record(Action::SignIn, "citizen", None, Outcome::Ok)
            .await
            .expect_err("no writer yet");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_millis(1));
        assert!(!journal.ready().await);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        down.store(false, Ordering::SeqCst);
        clock.advance(Duration::from_secs(1));
        assert!(journal.ready().await);
        assert!(journal.ready().await);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    /// An operation begun on a writer that then stopped fails when it
    /// finishes, after the journal moved to a new writer, and neither panics
    /// nor hangs.
    #[tokio::test]
    async fn an_operation_begun_before_a_reopen_fails_alone() {
        let lines = Lines::default();
        let opened = Arc::new(AtomicUsize::new(0));
        let first = AuditWriter::from_line_sink_without_posture(Box::new(lines.clone()));
        let journal = journal_over(first.clone())
            .with_reopen(lines.reopener(&opened), Arc::new(ManualClock::new()));
        let operation = journal
            .begin(Action::SignIn, "citizen", None)
            .await
            .expect("begin");
        lines.fail();
        journal
            .record(Action::SignOut, "citizen", None, Outcome::Ok)
            .await
            .expect_err("the sink is down");
        lines.heal();
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("after"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("recorded on the new writer");
        assert_eq!(opened.load(Ordering::SeqCst), 1);

        let finished =
            tokio::time::timeout(Duration::from_secs(10), operation.finish(Outcome::Ok, None))
                .await
                .expect("the finish does not hang");
        assert!(finished.is_err(), "the stopped writer takes no entry");
        first.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 5, "{entries:?}");
        assert_eq!(entries[0]["record"]["action"], "sign-in");
        assert_eq!(entries[1]["record"]["action"], "journal-resumed");
        assert_eq!(entries[2]["record"]["action"], "journal-resumed");
        assert_eq!(entries[3]["record"]["callId"], "after");
        assert_eq!(entries[4]["record"]["callId"], "after");
    }

    /// A file writer holds its destination's single-writer lock while any
    /// handle to it lives. The journal drops its own before it opens the
    /// file again; an entry still being written through the stopped writer
    /// keeps the lock, and the reopen waits for the next attempt.
    #[tokio::test]
    async fn a_file_destination_reopens_once_the_stopped_writer_is_dropped() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("temporary directory");
        let directory = root.path().join("audit");
        std::fs::create_dir(&directory).expect("audit directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("permissions");
        let path = directory.join("session.jsonl");
        let destination =
            AuditDestination::File(FileDestination::new(&path).expect("file destination"));
        let opened = Arc::new(AtomicUsize::new(0));
        let open: OpenWriter = {
            let destination = destination.clone();
            let opened = opened.clone();
            Arc::new(move || {
                opened.fetch_add(1, Ordering::SeqCst);
                let destination = destination.clone();
                Box::pin(async move { AuditWriter::open_without_posture(destination).await })
            })
        };
        let clock = Arc::new(ManualClock::new());
        let journal = journal_over(
            AuditWriter::open_without_posture(destination.clone())
                .await
                .expect("first writer"),
        )
        .with_reopen(open, clock.clone());
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("first"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("recorded");
        let operation = journal
            .begin(Action::SignIn, "citizen", None)
            .await
            .expect("begin");

        // The writer pins its active file: one moved away leaves it not
        // ready, as a failed write does.
        let moved = root.path().join("moved.jsonl");
        std::fs::rename(&path, &moved).expect("move the active file");
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("locked"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("the operation still holds the stopped writer's lock");
        assert_eq!(opened.load(Ordering::SeqCst), 1);

        operation
            .finish(Outcome::Ok, None)
            .await
            .expect_err("the stopped writer takes no entry");
        tokio::task::yield_now().await;
        clock.advance(Duration::from_secs(1));
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                None,
                facts("reopened"),
                Outcome::Ok,
                None,
            )
            .await
            .expect("recorded through the reopened file");
        assert_eq!(opened.load(Ordering::SeqCst), 2);

        let before = std::fs::read_to_string(&moved).expect("moved file");
        assert!(before.contains("\"first\""), "{before}");
        let after = std::fs::read_to_string(&path).expect("reopened file");
        assert!(after.contains("\"reopened\""), "{after}");
        assert!(!after.contains("\"locked\""), "{after}");
    }
}
