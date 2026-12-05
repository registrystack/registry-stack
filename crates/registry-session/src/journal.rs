// SPDX-License-Identifier: Apache-2.0

//! The minimized audit stream for sign-in, sign-out and service function
//! calls. It names people and the sign-in clients only by keyed pseudonyms,
//! and never holds a token, a call pass, a cookie, a state value, a path, a
//! query or a network address. The gateway check writes nothing for a module
//! or page call: only a session's start and its ends are recorded, and for a
//! function call, its admission and each swap of its pass for a token.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use registry_platform_audit::{
    AuditError, AuditKeyHasher, AuditRequest, AuditUnavailable, AuditWriter,
};
use serde_json::{json, Map, Value};

use crate::clock::Clock;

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
    /// A function's host swapped its pass for the person's token to one
    /// module.
    FunctionSwap,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::SignOut => "sign-out",
            Self::SessionEnded => "session-ended",
            Self::FunctionAdmit => "function-admit",
            Self::FunctionSwap => "function-swap",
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
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Refused => "refused",
            Self::RevocationFailed => "revocation-failed",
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
    hasher: AuditKeyHasher,
    issuer: String,
    /// The pseudonym of each kind's client at the issuer.
    clients: HashMap<String, String>,
}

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
    kind: String,
    client: String,
    person: Option<String>,
    call: Map<String, Value>,
}

/// What a call record names: the function, the call id, and for a swap the
/// module reached. Never a path, a query or a pass.
#[derive(Clone, Copy, Debug)]
pub struct CallFacts<'a> {
    pub function: &'a str,
    pub call_id: &'a str,
    pub module: Option<&'a str>,
}

impl CallFacts<'_> {
    fn into_map(self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("function".to_owned(), Value::from(self.function));
        map.insert("callId".to_owned(), Value::from(self.call_id));
        if let Some(module) = self.module {
            map.insert("module".to_owned(), Value::from(module));
        }
        map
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

    /// Record an operation before issuer I/O starts. The terminal response is
    /// owed through [`Operation::finish`].
    pub async fn begin(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
    ) -> Result<Operation, JournalError> {
        self.begin_with(action, kind, person, Map::new()).await
    }

    async fn begin_with(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
        call: Map<String, Value>,
    ) -> Result<Operation, JournalError> {
        let client = self
            .clients
            .get(kind)
            .cloned()
            .ok_or(JournalError::UnknownKind)?;
        let person = person.map(str::to_owned);
        let writer = self.writer().await.ok_or(JournalError::NotReady)?;
        let correlation = crate::store::random_token().map_err(|_| JournalError::Random)?;
        let request = writer
            .begin(
                AUDIT_SCHEMA,
                correlation,
                record(action, None, kind, &client, person.as_deref(), &call),
                record(
                    action,
                    Some("unfinished"),
                    kind,
                    &client,
                    person.as_deref(),
                    &call,
                ),
            )
            .await?;
        Ok(Operation {
            request,
            action,
            kind: kind.to_owned(),
            client,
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
    /// returns, so a step the journal cannot hold does not go ahead.
    pub async fn record_call(
        &self,
        action: Action,
        kind: &str,
        person: Option<&str>,
        call: CallFacts<'_>,
    ) -> Result<(), JournalError> {
        self.begin_with(action, kind, person, call.into_map())
            .await?
            .finish(Outcome::Ok, None)
            .await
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
                *self.slot() = Some(writer.clone());
                // The one place a recovery is known.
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
        let person = person.or(self.person.as_deref());
        let response = record(
            self.action,
            Some(outcome.as_str()),
            &self.kind,
            &self.client,
            person,
            &self.call,
        );
        self.request
            .finish(response)
            .await
            .map_err(JournalError::from)
    }
}

fn record(
    action: Action,
    outcome: Option<&str>,
    kind: &str,
    client: &str,
    person: Option<&str>,
    call: &Map<String, Value>,
) -> Value {
    let mut record = json!({
        "event": "session",
        "action": action.as_str(),
        "signIn": kind,
        "clientPseudonym": client,
    });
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

    fn facts(call_id: &str) -> CallFacts<'_> {
        CallFacts {
            function: "renew",
            call_id,
            module: None,
        }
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

    #[tokio::test]
    async fn a_call_record_names_the_function_call_and_module_and_nothing_else() {
        let lines = Lines::default();
        let (journal, writer) = journal(&lines);
        journal
            .record_call(
                Action::FunctionAdmit,
                "citizen",
                Some("person-pseudonym"),
                CallFacts {
                    function: "renew",
                    call_id: "call-1",
                    module: None,
                },
            )
            .await
            .expect("admission");
        journal
            .record_call(
                Action::FunctionSwap,
                "citizen",
                Some("person-pseudonym"),
                CallFacts {
                    function: "renew",
                    call_id: "call-1",
                    module: Some("breg"),
                },
            )
            .await
            .expect("swap");
        writer.wait_for_detached_entries();
        let entries = lines.entries();
        assert_eq!(entries.len(), 4, "{entries:?}");
        let records: Vec<&Value> = entries.iter().map(|entry| &entry["record"]).collect();
        assert_eq!(records[1]["action"], "function-admit");
        assert_eq!(records[1]["outcome"], "ok");
        assert_eq!(records[1]["function"], "renew");
        assert_eq!(records[1]["callId"], "call-1");
        assert!(records[1].get("module").is_none());
        assert_eq!(records[3]["action"], "function-swap");
        assert_eq!(records[3]["module"], "breg");
        for record in records {
            let record = record.as_object().expect("record");
            assert!(record.keys().all(|key| matches!(
                key.as_str(),
                "event"
                    | "action"
                    | "outcome"
                    | "signIn"
                    | "clientPseudonym"
                    | "principalPseudonym"
                    | "function"
                    | "callId"
                    | "module"
            )));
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
            .record_call(Action::FunctionAdmit, "citizen", None, facts("down"))
            .await
            .expect_err("the sink is down");
        // The writer that stopped is replaced, and the new one finds the sink
        // still down.
        journal
            .record_call(Action::FunctionAdmit, "citizen", None, facts("still"))
            .await
            .expect_err("the sink is still down");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        lines.heal();
        journal
            .record_call(Action::FunctionAdmit, "citizen", None, facts("early"))
            .await
            .expect_err("no second attempt within the second");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(1));
        journal
            .record_call(Action::FunctionAdmit, "citizen", None, facts("healed"))
            .await
            .expect("recorded after the sink healed");
        assert!(journal.ready().await);

        let entries = lines.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert!(entries
            .iter()
            .all(|entry| entry["record"]["callId"] == "healed"));
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    /// A flood of calls while the destination stays down opens at most one
    /// writer a second.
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
            .record_call(Action::FunctionAdmit, "citizen", None, facts("after"))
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
        assert_eq!(entries.len(), 3, "{entries:?}");
        assert_eq!(entries[0]["record"]["action"], "sign-in");
        assert_eq!(entries[1]["record"]["callId"], "after");
        assert_eq!(entries[2]["record"]["callId"], "after");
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
            .record_call(Action::FunctionAdmit, "citizen", None, facts("first"))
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
            .record_call(Action::FunctionAdmit, "citizen", None, facts("locked"))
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
            .record_call(Action::FunctionAdmit, "citizen", None, facts("reopened"))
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
