// SPDX-License-Identifier: Apache-2.0

//! The minimized audit stream for sign-in, sign-out, acting-for choices and
//! service function calls. It names people, sign-in clients and acting-for
//! parties only by keyed pseudonyms, and never holds a token, a call pass, a
//! cookie, a state value, a path, a query, a party UUID or a network address.
//! The gateway check writes nothing for a module or page call: only a
//! session's start and its ends, changes to its chosen party, and for a
//! function call, its admission or a refusal of a known caller, each swap
//! presented with a live pass, and the pass's end are recorded. A pre-journal
//! refused change of the chosen party writes nothing either: Session decides
//! nothing about the party. Only a session that ends after an `acting-for-set`
//! entry is written gets a compensating refusal. A product path appears only
//! as its route value, with every segment that could name a record replaced.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use registry_platform_audit::{
    AuditEntry, AuditError, AuditKeyHasher, AuditRequest, AuditUnavailable, AuditWriter,
};
use registry_platform_oidc::call_context::{ActingForContext, CallContextCallerKind};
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
    #[error("an audit pseudonym could not be derived")]
    Pseudonym,
}

impl From<PseudonymError> for JournalError {
    fn from(_: PseudonymError) -> Self {
        Self::Pseudonym
    }
}

const AUDIT_SCHEMA: &str = "registry-session-audit/v1";
const PRINCIPAL_CLASS: &str = "session-principal-v1";
const CLIENT_CLASS: &str = "session-client-v1";
const ACTING_FOR_CLASS: &str = "session-acting-for-v1";
const ACTING_FOR_REGISTER: &str = "actingForRegister";
const ACTING_FOR_REFERENCE: &str = "actingForReference";
const PREVIOUS_ACTING_FOR_REGISTER: &str = "previousActingForRegister";
const PREVIOUS_ACTING_FOR_REFERENCE: &str = "previousActingForReference";

#[derive(Clone, Copy, Debug)]
pub enum Action {
    SignIn,
    SignOut,
    /// A renewal the issuer refused ended the session.
    SessionEnded,
    /// A signed-in person chose or switched the party they act for.
    ActingForSet,
    /// A signed-in person cleared the party they act for.
    ActingForCleared,
    /// A page's call to a service function was admitted and given a pass.
    FunctionAdmit,
    /// A verified webhook delivery was admitted, or refused for want of a
    /// pass. An unverified delivery is never journaled.
    WebhookAdmit,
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
            Self::ActingForSet => "acting-for-set",
            Self::ActingForCleared => "acting-for-cleared",
            Self::FunctionAdmit => "function-admit",
            Self::WebhookAdmit => "webhook-admit",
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
        Self::call(function, call_id, "cookie", CallContextCallerKind::Person)
            .with("via", "page")
            .with("declarationDigest", declaration)
    }

    pub(crate) fn machine_admission(
        function: &str,
        call_id: &str,
        via: &str,
        declaration: &str,
    ) -> Self {
        Self::call(function, call_id, "machine", CallContextCallerKind::Service)
            .with("via", via)
            .with("declarationDigest", declaration)
    }

    /// A verified webhook delivery to `function`, at the webhook door. The
    /// holder adds its event.
    pub(crate) fn webhook_admission(function: &str, call_id: &str, declaration: &str) -> Self {
        Self::call(function, call_id, "webhook", CallContextCallerKind::Service)
            .with("delivery", "inline")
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
        Self::call(function, call_id, "pass", CallContextCallerKind::Person)
    }

    /// A swap presented at the pass door with a live non-public pass holder.
    /// Public passes stay outside the per-call audit path.
    pub(crate) fn swap_for_holder(
        function: &str,
        call_id: &str,
        holder: &crate::pass::PassHolder,
    ) -> Self {
        let Some(caller_kind) = holder.caller_kind() else {
            return Self(Map::new());
        };
        Self::call(function, call_id, "pass", caller_kind)
    }

    #[cfg(test)]
    pub(crate) fn caller_kind_value(&self) -> Option<&str> {
        self.0.get("callerKind").and_then(Value::as_str)
    }

    /// A BReg source read at the review door, which has no function call id.
    #[must_use]
    pub fn source_swap() -> Self {
        Self(Map::new())
            .with("door", "review")
            .with("callerKind", CallContextCallerKind::Person.as_str())
    }

    pub(crate) fn credential_withheld_for(self, authorization: &str) -> Self {
        self.with("credentialWithheldFor", authorization)
    }

    /// The end of a person's call admitted at the cookie door.
    #[must_use]
    pub fn end(ended: &EndedPass) -> Self {
        let (door, caller_kind, run) = match &ended.holder {
            crate::pass::PassHolder::Person { .. } => {
                ("cookie", CallContextCallerKind::Person, None)
            }
            crate::pass::PassHolder::Service { run, .. } => (
                "machine",
                CallContextCallerKind::Service,
                Some(run.as_ref()),
            ),
            crate::pass::PassHolder::Webhook { .. } => {
                ("webhook", CallContextCallerKind::Service, None)
            }
            crate::pass::PassHolder::Public { .. } => return Self(Map::new()),
        };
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
        let mut facts = Self::call(&ended.function, &ended.call_id, door, caller_kind)
            .with("ended", ended.ended.as_str())
            .with("swaps", swaps);
        if let Some(run) = run {
            facts = match run {
                Some(run) => facts.with("via", "coordinator").run(run),
                None => facts.with("via", "machine"),
            };
        }
        if let Some(status) = ended.status {
            facts = facts.with("status", status);
        }
        if let Some(answer_ended) = ended.answer_ended {
            facts = facts.with("answerEnded", answer_ended.as_str());
        }
        facts.bundle_digest(ended.bundle_digest.as_deref())
    }

    fn call(function: &str, call_id: &str, door: &str, caller_kind: CallContextCallerKind) -> Self {
        Self(Map::new())
            .with("function", function)
            .with("callId", call_id)
            .with("door", door)
            .with("callerKind", caller_kind.as_str())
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

    /// Attach the acting-for register and keyed reference for a party-bound
    /// function admission or swap.
    pub(crate) fn acting_for(
        mut self,
        journal: &Journal,
        acting_for: &ActingForContext,
    ) -> Result<Self, PseudonymError> {
        journal.insert_acting_for(&mut self.0, acting_for, false)?;
        Ok(self)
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

    /// The stable keyed reference of one acting-for `(register, party)` pair
    /// in this journal.
    fn acting_for_reference(
        &self,
        acting_for: &ActingForContext,
    ) -> Result<String, PseudonymError> {
        pseudonym(
            &self.hasher,
            ACTING_FOR_CLASS,
            &json!([acting_for.register, acting_for.party]),
        )
    }

    /// Insert the clear register and keyed reference of an acting-for pair,
    /// shared by choice records and function admission/swap records.
    fn insert_acting_for(
        &self,
        fields: &mut Map<String, Value>,
        acting_for: &ActingForContext,
        previous: bool,
    ) -> Result<(), PseudonymError> {
        let (register_key, reference_key) = if previous {
            (PREVIOUS_ACTING_FOR_REGISTER, PREVIOUS_ACTING_FOR_REFERENCE)
        } else {
            (ACTING_FOR_REGISTER, ACTING_FOR_REFERENCE)
        };
        let reference = self.acting_for_reference(acting_for)?;
        fields.insert(
            register_key.to_owned(),
            Value::from(acting_for.register.as_str()),
        );
        fields.insert(reference_key.to_owned(), Value::from(reference));
        Ok(())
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

    /// Record a signed-in person's choice of (or switch to) an acting-for
    /// party before storing it, both halves written before it returns.
    /// `previous` adds `previousActingForRegister` and
    /// `previousActingForReference` only when it differs from `chosen`.
    pub(crate) async fn record_acting_for_set(
        &self,
        kind: &str,
        person: &str,
        chosen: &ActingForContext,
        previous: Option<&ActingForContext>,
    ) -> Result<(), JournalError> {
        self.record_acting_for_choice(kind, person, chosen, previous, Outcome::Ok, None)
            .await
    }

    /// Record the compensating refusal when a session ended between an
    /// `acting-for-set` entry and storing the choice, both halves written
    /// before it returns. `reason` is the suffix of the problem code answered
    /// to the caller (such as `expired`).
    pub(crate) async fn record_acting_for_set_refused(
        &self,
        kind: &str,
        person: &str,
        chosen: &ActingForContext,
        previous: Option<&ActingForContext>,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.record_acting_for_choice(
            kind,
            person,
            chosen,
            previous,
            Outcome::Refused,
            Some(reason),
        )
        .await
    }

    async fn record_acting_for_choice(
        &self,
        kind: &str,
        person: &str,
        chosen: &ActingForContext,
        previous: Option<&ActingForContext>,
        outcome: Outcome,
        reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut fields = Map::new();
        self.insert_acting_for(&mut fields, chosen, false)?;
        if let Some(previous) = previous.filter(|previous| *previous != chosen) {
            self.insert_acting_for(&mut fields, previous, true)?;
        }
        self.begin_with(Action::ActingForSet, Some(kind), Some(person), fields)
            .await?
            .respond(outcome, reason, None)
            .await
            .map(drop)
    }

    /// Record that a signed-in person cleared their acting-for party after
    /// removing it from the store, both halves written before it returns.
    pub(crate) async fn record_acting_for_cleared(
        &self,
        kind: &str,
        person: &str,
        removed: &ActingForContext,
    ) -> Result<(), JournalError> {
        let mut fields = Map::new();
        self.insert_acting_for(&mut fields, removed, false)?;
        self.begin_with(Action::ActingForCleared, Some(kind), Some(person), fields)
            .await?
            .respond(Outcome::Ok, None, None)
            .await
            .map(drop)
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
        let (kind, person, facts) = match holder {
            PassHolder::Person {
                kind, principal, ..
            } => (
                Some(kind.as_str()),
                Some(principal.as_str()),
                facts.with("callerKind", CallContextCallerKind::Person.as_str()),
            ),
            PassHolder::Service {
                client,
                client_id: _,
                role,
                ..
            } => {
                // Only the keyed journal pseudonym `client` enters the audit
                // journal; never the raw verified `client_id`.
                let facts = facts
                    .with("callerKind", CallContextCallerKind::Service.as_str())
                    .with("clientPseudonym", client.as_str());
                let facts = match (action, role) {
                    (Action::FunctionAdmit, Some(role)) => facts.with("callerRole", role.as_str()),
                    _ => facts,
                };
                (None, None, facts)
            }
            PassHolder::Webhook { event } => (
                None,
                None,
                facts
                    .with("callerKind", CallContextCallerKind::Service.as_str())
                    .with("via", "webhook")
                    .with("webhookEvent", event.as_str()),
            ),
            PassHolder::Public { .. } => return Err(JournalError::PublicCall),
        };
        self.begin_with(action, kind, person, facts.0)
            .await?
            .respond(outcome, reason, None)
            .await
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
pub(crate) mod tests {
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

    pub(crate) fn keyed_journal<'a>(
        writer: AuditWriter,
        issuer: &str,
        clients: impl IntoIterator<Item = (&'a str, &'a str)>,
        secret_byte: u8,
    ) -> Journal {
        let profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![
            secret_byte;
            32
        ]))
        .expect("keyed audit profile");
        Journal::new(writer, profile.key_hasher(), issuer, clients).expect("keyed journal")
    }

    pub(crate) fn assert_keyed_service_journal(
        raw_text: &str,
        raw_clients: &[(&str, &str)],
        calls: &[(&str, String, String, &str)],
        actions: &[&str],
    ) {
        for (label, raw_client) in raw_clients {
            assert!(!raw_text.contains(raw_client), "{label}: raw client leaked");
        }
        let entries: Vec<Value> = raw_text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("journal json"))
            .collect();
        assert_eq!(entries.len(), calls.len() * actions.len() * 2);
        assert!(
            entries.iter().all(|e| {
                e["record"]
                    .as_object()
                    .expect("record")
                    .keys()
                    .all(|key| CALL_KEYS.contains(&key.as_str()))
            }),
            "unexpected journal key"
        );
        for (label, call_id, pseudonym, via) in calls {
            for action in actions {
                let matching: Vec<&Value> = entries
                    .iter()
                    .filter(|e| {
                        e["record"]["action"] == *action
                            && e["record"]["callId"].as_str() == Some(call_id.as_str())
                    })
                    .collect();
                assert_eq!(matching.len(), 2, "{label}: {action} pair");
                assert!(
                    matching.iter().all(|e| {
                        let r = &e["record"];
                        r["clientPseudonym"].as_str() == Some(pseudonym.as_str())
                            && r["callerKind"] == "service"
                            && (*action == "function-swap" || r["via"] == *via)
                    }),
                    "{label}: {action} record fields mismatch"
                );
            }
        }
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
    const CALL_KEYS: [&str; 28] = [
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
        "answerEnded",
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
                    acting_for: None,
                },
                ended: crate::pass::Ended::Released,
                swaps: vec![(
                    "breg".to_owned(),
                    crate::pass::SwapCounts { ok: 2, refused: 1 },
                )],
                status: Some(201),
                bundle_digest: None,
                product_refused: false,
                answer_ended: None,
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

    fn test_holders() -> (
        crate::pass::PassHolder,
        crate::pass::PassHolder,
        crate::pass::PassHolder,
    ) {
        (
            crate::pass::PassHolder::Person {
                session: crate::store::SessionKey::of_cookie("session-a"),
                kind: "citizen".to_owned(),
                principal: "service-like-pseudonym".to_owned(),
                acting_for: None,
            },
            crate::pass::tests::service_holder(
                "person-like-pseudonym",
                "scheduler-client",
                Some("scheduler"),
                None,
            ),
            crate::pass::PassHolder::Public {
                declaration: "d".repeat(64),
            },
        )
    }

    #[test]
    fn machine_and_service_call_facts_derive_caller_kind_from_holder_not_default_person() {
        let digest = "d".repeat(64);
        assert_eq!(
            CallFacts::machine_admission("renew", "call-1", "machine", &digest).caller_kind_value(),
            Some("service")
        );

        let (person, service, public) = test_holders();
        let ended = |call_id: &str, holder| EndedPass {
            function: "renew".to_owned(),
            call_id: call_id.to_owned(),
            holder,
            ended: crate::pass::Ended::Released,
            swaps: Vec::new(),
            status: Some(200),
            bundle_digest: None,
            product_refused: false,
            answer_ended: None,
        };
        for (call_id, holder, expected) in [
            ("call-person", person, Some("person")),
            ("call-service", service, Some("service")),
            ("call-public", public, None),
        ] {
            let swap = CallFacts::swap_for_holder("renew", call_id, &holder);
            let end = CallFacts::end(&ended(call_id, holder));
            assert_eq!(swap.caller_kind_value(), expected, "{call_id}");
            assert_eq!(end.caller_kind_value(), expected, "{call_id}");
            if expected.is_none() {
                assert!(swap.0.is_empty() && end.0.is_empty(), "{call_id}");
            }
        }
    }

    #[tokio::test]
    async fn record_holder_enforces_holder_caller_kind_and_rejects_public() {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        let (person, service, public) = test_holders();

        // Even if CallFacts carried the opposite callerKind, record_holder
        // writes the verified holder's callerKind.
        for (holder, call_id, facts) in [
            (
                &person,
                "call-person",
                CallFacts::swap("renew", "call-person")
                    .with("callerKind", "service")
                    .authority("service")
                    .service_role(Some("lookup")),
            ),
            (
                &service,
                "call-service",
                CallFacts::swap("renew", "call-service")
                    .authority("service")
                    .service_role(Some("lookup")),
            ),
        ] {
            journal
                .record_holder(Action::FunctionSwap, holder, facts, Outcome::Ok, None)
                .await
                .unwrap_or_else(|error| panic!("{call_id}: {error}"));
        }
        let err = journal
            .record_holder(
                Action::FunctionSwap,
                &public,
                CallFacts::swap("browse", "call-public"),
                Outcome::Ok,
                None,
            )
            .await
            .expect_err("public holder must be rejected");
        assert!(matches!(err, JournalError::PublicCall));

        writer.wait_for_detached_entries();
        let responses: Vec<Value> = lines
            .entries()
            .into_iter()
            .filter(|entry| entry["phase"] == "response")
            .map(|entry| entry["record"].clone())
            .collect();
        assert_eq!(responses.len(), 2);
        for (record, (call_id, caller_kind)) in responses
            .iter()
            .zip([("call-person", "person"), ("call-service", "service")])
        {
            assert_eq!(record["callId"], call_id);
            assert_eq!(record["callerKind"], caller_kind);
            assert_eq!(record["serviceRole"], "lookup");
            assert!(record.get("callerRole").is_none());
        }
    }

    #[tokio::test]
    async fn service_holder_journal_records_only_keyed_client_pseudonym_never_raw_client_id() {
        let lines = Lines::default();
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(lines.clone()));
        let journal = keyed_journal(
            writer.clone(),
            "https://issuer.example",
            [("citizen", "citizen-app")],
            0x5a,
        );
        let digest = "d".repeat(64);
        let run = RunCorrelation {
            id: "00000000-0000-4000-8000-000000000001".to_owned(),
            step: "review".to_owned(),
            attempt: 2,
        };
        let cases = [
            (
                "machine",
                "call-machine",
                "raw-machine-client-canary",
                Some("scheduler"),
                None,
            ),
            (
                "coordinator",
                "call-coordinator",
                "raw-coordinator-client-canary",
                None,
                Some(run),
            ),
        ];

        let mut expected = Vec::with_capacity(cases.len());
        for (label, call_id, raw_client_id, role, run) in &cases {
            let via = if run.is_some() {
                "coordinator"
            } else {
                "machine"
            };
            let pseudonym = journal.client(raw_client_id).expect("keyed pseudonym");
            assert!(
                pseudonym.starts_with("hmac-sha256:") && pseudonym != *raw_client_id,
                "{label}: expected keyed pseudonym distinct from raw client id"
            );
            let holder =
                crate::pass::tests::service_holder(&pseudonym, raw_client_id, *role, run.clone());
            let admit = run.as_ref().map_or_else(
                || CallFacts::machine_admission("renew", call_id, via, &digest),
                |r| CallFacts::machine_admission("renew", call_id, via, &digest).run(r),
            );
            let swap = CallFacts::swap_for_holder("renew", call_id, &holder)
                .authority("service")
                .service_role(Some("lookup"))
                .module("breg", Some("breg"))
                .route("/records")
                .method_class(true);
            for (action, facts) in [(Action::FunctionAdmit, admit), (Action::FunctionSwap, swap)] {
                journal
                    .record_holder(action, &holder, facts, Outcome::Ok, None)
                    .await
                    .expect("record written");
            }
            journal
                .record_end(&EndedPass {
                    function: "renew".to_owned(),
                    call_id: (*call_id).to_owned(),
                    holder,
                    ended: crate::pass::Ended::Released,
                    swaps: vec![(
                        "breg".to_owned(),
                        crate::pass::SwapCounts { ok: 1, refused: 0 },
                    )],
                    status: Some(200),
                    bundle_digest: None,
                    product_refused: false,
                    answer_ended: None,
                })
                .await
                .expect("end recorded");
            expected.push((*label, (*call_id).to_owned(), pseudonym, via));
        }

        writer.wait_for_detached_entries();
        let raw_text =
            String::from_utf8(lines.lines.lock().expect("lines").clone()).expect("utf-8");
        let raw_clients: Vec<(&str, &str)> = cases.iter().map(|c| (c.0, c.2)).collect();
        assert_keyed_service_journal(
            &raw_text,
            &raw_clients,
            &expected,
            &["function-admit", "function-swap", "function-end"],
        );
    }

    /// A line sink that accepts `allow_lines` newline-terminated entries and
    /// fails every write after that.
    #[derive(Clone)]
    struct FailAfterLines {
        lines: Lines,
        allow_lines: Arc<AtomicUsize>,
    }

    impl FailAfterLines {
        fn new(allow_lines: usize) -> Self {
            Self {
                lines: Lines::default(),
                allow_lines: Arc::new(AtomicUsize::new(allow_lines)),
            }
        }
    }

    impl Write for FailAfterLines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.allow_lines.load(Ordering::SeqCst) == 0 {
                return Err(std::io::Error::other("the audit sink failed"));
            }
            let written = self.lines.write(bytes)?;
            let newlines = bytes[..written].iter().filter(|&&b| b == b'\n').count();
            if newlines > 0 {
                let _ = self
                    .allow_lines
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        Some(left.saturating_sub(newlines))
                    });
            }
            Ok(written)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.lines.flush()
        }
    }

    fn acting_for(register: &str, party: &str) -> ActingForContext {
        ActingForContext {
            register: register.to_owned(),
            party: party.to_owned(),
        }
    }

    fn keyed_test_journal(
        sink: impl Write + Send + 'static,
        secret_byte: u8,
    ) -> (Journal, AuditWriter) {
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(sink));
        let journal = keyed_journal(
            writer.clone(),
            "urn:issuer:test",
            [("citizen", "citizen-app")],
            secret_byte,
        );
        (journal, writer)
    }

    fn raw_text(lines: &Lines) -> String {
        String::from_utf8(lines.lines.lock().expect("lines").clone()).expect("utf-8")
    }

    fn assert_no_canaries(label: &str, text: &str, canaries: &[&str]) {
        for canary in canaries {
            assert!(
                !text.contains(canary),
                "{label}: raw value leaked: {canary}"
            );
        }
    }

    async fn run_acting_for_op(
        journal: &Journal,
        op: &str,
        kind: &str,
        person: &str,
        chosen: &ActingForContext,
        previous: Option<&ActingForContext>,
    ) -> Result<(), JournalError> {
        match op {
            "set" => {
                journal
                    .record_acting_for_set(kind, person, chosen, previous)
                    .await
            }
            "refused" => {
                journal
                    .record_acting_for_set_refused(
                        kind,
                        person,
                        chosen,
                        previous,
                        crate::wire::ProblemKind::Expired.suffix(),
                    )
                    .await
            }
            "clear" => {
                journal
                    .record_acting_for_cleared(kind, person, chosen)
                    .await
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn acting_for_set_switch_refusal_and_clear_match_both_phases() {
        let lines = Lines::default();
        let (journal, writer) = keyed_test_journal(lines.clone(), 0x42);
        let subject_canary = "subject-acting-for-canary";
        let party_a = "11111111-1111-4111-8111-111111111111";
        let party_b = "22222222-2222-4222-8222-222222222222";
        let register_a = "urn:register:alpha";
        let register_b = "urn:register:beta";
        let pair_a = acting_for(register_a, party_a);
        let pair_b = acting_for(register_b, party_b);

        let person = journal.person(subject_canary).expect("person pseudonym");
        let client = journal.client("citizen-app").expect("client pseudonym");
        let ref_a = journal.acting_for_reference(&pair_a).expect("pair_a ref");
        let ref_b = journal.acting_for_reference(&pair_b).expect("pair_b ref");

        let expired = crate::wire::ProblemKind::Expired.suffix();
        journal
            .record_acting_for_set("citizen", &person, &pair_a, None)
            .await
            .expect("first set");
        journal
            .record_acting_for_set("citizen", &person, &pair_b, Some(&pair_a))
            .await
            .expect("switch");
        journal
            .record_acting_for_set("citizen", &person, &pair_b, Some(&pair_b))
            .await
            .expect("same pair omits previous");
        journal
            .record_acting_for_set_refused("citizen", &person, &pair_a, None, expired)
            .await
            .expect("compensating refusal without previous");
        journal
            .record_acting_for_set_refused("citizen", &person, &pair_b, Some(&pair_a), expired)
            .await
            .expect("compensating refusal with previous");
        journal
            .record_acting_for_cleared("citizen", &person, &pair_b)
            .await
            .expect("clear");

        writer.wait_for_detached_entries();
        assert_no_canaries(
            "journal",
            &raw_text(&lines),
            &[subject_canary, party_a, party_b],
        );

        let entries = lines.entries();
        assert_eq!(entries.len(), 12, "{entries:?}");

        let expected_record =
            |action: &str, chosen: (&str, &str), previous: Option<(&str, &str)>| {
                let mut rec = json!({
                    "event": "session",
                    "action": action,
                    "signIn": "citizen",
                    "clientPseudonym": client,
                    "principalPseudonym": person,
                    "actingForRegister": chosen.0,
                    "actingForReference": chosen.1,
                });
                if let Some((prev_reg, prev_ref)) = previous {
                    rec["previousActingForRegister"] = Value::from(prev_reg);
                    rec["previousActingForReference"] = Value::from(prev_ref);
                }
                rec
            };

        let a = (register_a, ref_a.as_str());
        let b = (register_b, ref_b.as_str());
        let cases = [
            ("first set", "acting-for-set", a, None, "ok", None),
            ("switch", "acting-for-set", b, Some(a), "ok", None),
            ("same pair", "acting-for-set", b, None, "ok", None),
            (
                "refused first set",
                "acting-for-set",
                a,
                None,
                "refused",
                Some("expired"),
            ),
            (
                "refused switch",
                "acting-for-set",
                b,
                Some(a),
                "refused",
                Some("expired"),
            ),
            ("clear", "acting-for-cleared", b, None, "ok", None),
        ];

        for (index, (label, action, chosen, previous, outcome, reason)) in
            cases.into_iter().enumerate()
        {
            let request = &entries[index * 2];
            let response = &entries[index * 2 + 1];
            let base = expected_record(action, chosen, previous);
            assert_eq!(request["schema"], AUDIT_SCHEMA, "{label}: request schema");
            assert_eq!(response["schema"], AUDIT_SCHEMA, "{label}: response schema");
            assert_eq!(request["phase"], "request", "{label}: request phase");
            assert_eq!(response["phase"], "response", "{label}: response phase");
            assert_eq!(
                request["correlation"], response["correlation"],
                "{label}: matching correlation"
            );
            assert_eq!(request["record"], base, "{label}: request record");

            let mut expected_response = base;
            expected_response["outcome"] = Value::from(outcome);
            if let Some(reason) = reason {
                expected_response["reason"] = Value::from(reason);
            }
            assert_eq!(
                response["record"], expected_response,
                "{label}: response record"
            );
        }
    }

    #[tokio::test]
    async fn acting_for_reference_is_keyed_over_both_inputs_and_reused_by_call_facts() {
        let lines_one = Lines::default();
        let (journal_one, writer_one) = keyed_test_journal(lines_one.clone(), 0x11);
        let (journal_two, _writer_two) = keyed_test_journal(Lines::default(), 0x22);

        let register_a = "urn:register:alpha";
        let register_b = "urn:register:beta";
        let party_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let party_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let pair_a = acting_for(register_a, party_a);

        let expected =
            AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![0x11; 32]))
                .expect("profile")
                .key_hasher()
                .audit_reference_hash(
                    "session-acting-for-v1",
                    "",
                    &json!([register_a, party_a]).to_string(),
                )
                .expect("direct hash");

        let ref_a = journal_one.acting_for_reference(&pair_a).expect("ref_a");
        assert_eq!(ref_a, expected);
        assert!(ref_a.starts_with("hmac-sha256:"), "{ref_a}");
        assert_no_canaries("ref_a", &ref_a, &[party_a, register_a]);
        assert_ne!(
            ref_a,
            journal_one
                .acting_for_reference(&acting_for(register_a, party_b))
                .expect("ref_same_reg"),
            "reference must depend on party"
        );
        assert_ne!(
            ref_a,
            journal_one
                .acting_for_reference(&acting_for(register_b, party_a))
                .expect("ref_same_party"),
            "reference must depend on register"
        );
        assert_ne!(
            ref_a,
            journal_two
                .acting_for_reference(&pair_a)
                .expect("ref_other_key"),
            "reference must depend on journal key"
        );
        assert_ne!(
            ref_a,
            journal_one
                .person_at(register_a, party_a)
                .expect("principal hash"),
            "session-acting-for-v1 must separate from session-principal-v1"
        );
        assert_ne!(
            ref_a,
            journal_one.client(party_a).expect("client hash"),
            "session-acting-for-v1 must separate from session-client-v1"
        );

        // The shared party-member construction is reused by CallFacts for
        // function admission and swap records.
        let person = journal_one.person("subject-canary").expect("person");
        let digest = "d".repeat(64);
        for (action, facts) in [
            (
                Action::FunctionAdmit,
                CallFacts::admission("renew", "call-1", &digest)
                    .acting_for(&journal_one, &pair_a)
                    .expect("admit party members"),
            ),
            (
                Action::FunctionSwap,
                CallFacts::swap("renew", "call-1")
                    .acting_for(&journal_one, &pair_a)
                    .expect("swap party members"),
            ),
        ] {
            journal_one
                .record_call(action, "citizen", Some(&person), facts, Outcome::Ok, None)
                .await
                .expect("call recorded");
        }

        writer_one.wait_for_detached_entries();
        assert_no_canaries(
            "call journal",
            &raw_text(&lines_one),
            &[party_a, "subject-canary"],
        );

        let entries = lines_one.entries();
        assert_eq!(entries.len(), 4, "{entries:?}");
        for entry in &entries {
            assert_eq!(entry["record"]["actingForRegister"], register_a);
            assert_eq!(entry["record"]["actingForReference"], ref_a);
        }
    }

    #[tokio::test]
    async fn acting_for_journal_propagates_request_response_and_kind_failures() {
        let subject_canary = "subject-failure-canary";
        let party_canary = "33333333-3333-4333-8333-333333333333";
        let previous_canary = "44444444-4444-4444-8444-444444444444";
        let canaries = [subject_canary, party_canary, previous_canary];
        let chosen = acting_for("urn:register:alpha", party_canary);
        let previous = acting_for("urn:register:previous", previous_canary);

        // Request-half failure (0 lines allowed) and response-half failure (1
        // line allowed) both propagate Unavailable and mark the journal faulted.
        for allow_lines in [0usize, 1usize] {
            for op in ["set", "refused", "clear"] {
                let sink = FailAfterLines::new(allow_lines);
                let (journal, _writer) = keyed_test_journal(sink.clone(), 0x77);
                let person = journal.person(subject_canary).expect("person");
                let err =
                    run_acting_for_op(&journal, op, "citizen", &person, &chosen, Some(&previous))
                        .await
                        .expect_err("expected failure");
                assert!(
                    matches!(err, JournalError::Unavailable(_)),
                    "{op} allow_lines={allow_lines}: expected Unavailable, got {err:?}"
                );
                assert_no_canaries(op, &format!("{err} | {err:?}"), &canaries);
                assert!(
                    !journal.ready().await,
                    "{op} allow_lines={allow_lines}: journal should be unready after fault"
                );
                assert_eq!(
                    sink.lines.entries().len(),
                    allow_lines,
                    "{op} allow_lines={allow_lines}: unexpected entry count"
                );
                assert_no_canaries(op, &raw_text(&sink.lines), &canaries);
            }
        }

        // Unknown sign-in kind fails before writing anything.
        let lines = Lines::default();
        let (journal, _writer) = keyed_test_journal(lines.clone(), 0x77);
        let person = journal.person(subject_canary).expect("person");
        for op in ["set", "refused", "clear"] {
            let err = run_acting_for_op(&journal, op, "unknown", &person, &chosen, None)
                .await
                .expect_err("unknown kind must fail");
            assert!(
                matches!(err, JournalError::UnknownKind),
                "{op}: expected UnknownKind, got {err:?}"
            );
            assert_no_canaries(op, &format!("{err} | {err:?}"), &canaries);
        }
        assert!(
            lines.entries().is_empty(),
            "unknown kind must write nothing"
        );
    }
}
