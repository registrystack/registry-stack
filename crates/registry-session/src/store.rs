// SPDX-License-Identifier: Apache-2.0

//! Bounded sessions and pending sign-ins.
//!
//! The service keeps them, sealed, in its PostgreSQL database, so a restart
//! keeps everyone signed in. Tests may keep them in memory instead, where
//! nothing survives a restart. A cookie carries only a random 256-bit
//! identifier; the store is keyed by its SHA-256 digest, so the store never
//! holds a value a browser presents. A session holds the person's tokens per
//! audience and the verified, allow-listed who-am-I claims, never a raw ID
//! token.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use registry_platform_httputil::BearerToken;
use registry_platform_oidc::call_context::ActingForContext;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::grants::{RefreshToken, Renewed};
use crate::journal::Journal;
use crate::pass::PassTable;
use crate::revoker::EndedSessions;
use crate::store_payload::{
    ActingForPayload, GrantPayload, PendingSignInPayload, PersonPayload, SessionPayload,
};
use crate::store_postgres::{self as postgres, Postgres, ReadTime};

/// How many rows one sweep of a table takes at most before it asks again.
const SWEEP_BATCH: u32 = 1000;

/// How many renewals the service runs at once: as many as its database
/// connections allow while the checks keep the rest.
pub(crate) const RENEWAL_LIMIT: usize = postgres::RENEWAL_LIMIT;

/// The length of a base64url encoding of 32 random bytes.
pub const TOKEN_LENGTH: usize = 43;

/// How many sessions one person holds at once: enough for a phone, a
/// computer and a spare, few enough that one person signing in again and again
/// cannot fill the store. A sign-in past this share ends that person's oldest
/// session.
pub const MAXIMUM_SESSIONS_PER_PERSON: usize = 3;

/// A fresh base64url encoding of 32 bytes from the operating system.
pub fn random_token() -> Result<String, registry_platform_crypto::RandomTokenError> {
    registry_platform_crypto::random_base64url(32)
}

/// Whether `value` has the shape of a token this service issues.
#[must_use]
pub fn well_formed_token(value: &str) -> bool {
    value.len() == TOKEN_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Compare two tokens without an early exit on the first differing byte.
#[must_use]
pub fn tokens_match(presented: &str, expected: &str) -> bool {
    registry_platform_crypto::constant_time_eq(presented.as_bytes(), expected.as_bytes())
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

/// The text of `token`, as its `Authorization` header carries it.
fn bearer_text(token: &BearerToken) -> Zeroizing<String> {
    let header = token.authorization_header_value();
    let text = header
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("BearerToken always builds a valid Bearer header");
    Zeroizing::new(text.to_owned())
}

/// The key a session is held under: the digest of its cookie, so the store
/// never holds a value a browser presents, and work done for a session (a
/// renewal, a call pass) can name it without a copy of the cookie.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SessionKey([u8; 32]);

impl SessionKey {
    /// The key of the session `cookie` names.
    #[must_use]
    pub fn of_cookie(cookie: &str) -> Self {
        Self(digest(cookie))
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionKey(..)")
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock leaves plain data behind, never a
    // half-applied invariant, so the entries stay usable.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A sign-in the service started and the issuer has not yet returned. A kind
/// of sign-in with several audiences signs in once per audience, so the
/// pending sign-in also carries what the earlier hops obtained.
pub struct PendingSignIn {
    pub kind: String,
    /// The path the person returns to after sign-in.
    pub return_to: String,
    /// The audience of each hop, in the order the hops run.
    pub audiences: Vec<String>,
    /// The index of the hop in flight.
    pub hop: usize,
    pub state: Zeroizing<String>,
    pub nonce: Zeroizing<String>,
    pub verifier: Zeroizing<String>,
    /// The person's identifier and allow-listed claims, learned at hop 0.
    pub person: Option<Person>,
    /// What the hops already finished obtained.
    pub grants: Vec<AudienceGrant>,
    expires_at: Option<Instant>,
}

/// Who the first hop of a sign-in established.
#[derive(Clone, Debug)]
pub struct Person {
    pub subject: String,
    pub claims: Map<String, Value>,
}

impl PendingSignIn {
    #[must_use]
    pub fn new(
        kind: String,
        return_to: String,
        audiences: Vec<String>,
        state: String,
        nonce: String,
        verifier: String,
    ) -> Self {
        Self {
            kind,
            return_to,
            audiences,
            hop: 0,
            state: Zeroizing::new(state),
            nonce: Zeroizing::new(nonce),
            verifier: Zeroizing::new(verifier),
            person: None,
            grants: Vec::new(),
            expires_at: None,
        }
    }

    /// The refresh tokens the finished hops obtained.
    #[must_use]
    pub fn refresh_tokens(&self) -> Vec<RefreshToken> {
        self.grants
            .iter()
            .filter_map(|grant| grant.refresh_token.clone())
            .collect()
    }

    /// The audience of the hop in flight.
    #[must_use]
    pub fn audience(&self) -> Option<&str> {
        self.audiences.get(self.hop).map(String::as_str)
    }

    /// Whether the hop in flight is the last one.
    #[must_use]
    pub fn is_last_hop(&self) -> bool {
        self.hop + 1 >= self.audiences.len()
    }

    /// Record what the hop in flight obtained and move to the next hop with a
    /// fresh `state`, `nonce` and `verifier`.
    pub fn advance(
        &mut self,
        grant: AudienceGrant,
        state: String,
        nonce: String,
        verifier: String,
    ) {
        self.grants.push(grant);
        self.hop += 1;
        self.state = Zeroizing::new(state);
        self.nonce = Zeroizing::new(nonce);
        self.verifier = Zeroizing::new(verifier);
    }
}

impl fmt::Debug for PendingSignIn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingSignIn")
            .field("kind", &self.kind)
            .field("hop", &self.hop)
            .finish_non_exhaustive()
    }
}

/// What a session holds for one audience.
pub struct AudienceGrant {
    pub audience: String,
    pub access_token: BearerToken,
    pub expires_at: Instant,
    /// When the issuer issued the token, which gives its lifetime.
    pub issued_at: Instant,
    pub refresh_token: Option<RefreshToken>,
}

impl fmt::Debug for AudienceGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AudienceGrant")
            .field("audience", &self.audience)
            .finish_non_exhaustive()
    }
}

pub struct Session {
    kind: String,
    issuer: String,
    subject: String,
    claims: Map<String, Value>,
    audiences: Vec<AudienceGrant>,
    deadline: Instant,
    external: bool,
    /// The last time a request presented the session, set by the store.
    last_seen: Instant,
    /// The renewal lock of the in-memory backend.
    renewal: Arc<tokio::sync::Mutex<()>>,
    /// The order the store admitted this session in, so a person's oldest
    /// session is the one with the smallest value.
    admitted: u64,
    /// Set after the issuer could not be reached for a renewal, so checks do
    /// not ask again at once.
    backoff: Option<Backoff>,
    /// The party the person chose to act for in this session, if any.
    acting_for: Option<ActingForContext>,
}

/// How long renewals wait after the issuer could not be reached: 5 seconds,
/// doubling with each further failure to at most 60.
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAXIMUM_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
struct Backoff {
    failures: u32,
    retry_after: Instant,
}

impl Session {
    /// A session of `kind` for the person `subject` at `issuer`. `claims`
    /// holds allow-listed who-am-I values only. `deadline` is the absolute end
    /// of the session, whatever renewals it makes.
    #[must_use]
    pub fn new(
        kind: String,
        issuer: String,
        subject: String,
        claims: Map<String, Value>,
        audiences: Vec<AudienceGrant>,
        deadline: Instant,
    ) -> Self {
        Self {
            kind,
            issuer,
            subject,
            claims,
            audiences,
            deadline,
            external: false,
            last_seen: deadline,
            renewal: Arc::new(tokio::sync::Mutex::new(())),
            admitted: 0,
            backoff: None,
            acting_for: None,
        }
    }

    /// The kind of sign-in the session was opened by.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The issuer that identified the person.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Identify a session whose deadline includes the expiry of its product grants.
    pub(crate) fn external(mut self) -> Self {
        self.external = true;
        self
    }

    /// The person's identifier at the issuer.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Every refresh token the session holds, for revocation at sign-out.
    #[must_use]
    pub fn refresh_tokens(&self) -> Vec<RefreshToken> {
        self.audiences
            .iter()
            .filter_map(|grant| grant.refresh_token.clone())
            .collect()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// One read of a live session, taken at one instant: what a door decides
/// with. It holds no refresh token and no lock.
#[derive(Clone)]
pub struct View {
    pub kind: String,
    pub(crate) external: bool,
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) claims: Map<String, Value>,
    /// The party the person chose to act for in this session, if any.
    pub(crate) acting_for: Option<ActingForContext>,
    /// The instant of the read.
    pub(crate) now: Instant,
    grants: Vec<ViewGrant>,
}

#[derive(Clone)]
struct ViewGrant {
    audience: String,
    access: Access,
    refreshable: bool,
}

/// What a view holds for one audience.
pub(crate) enum Grant {
    /// The session holds no token for the audience.
    Missing,
    /// The token expired and cannot be renewed, so the session is over.
    Over,
    /// The token, current or due for renewal.
    Held(Access),
}

impl View {
    /// The token the session held for `audience` at the read.
    pub(crate) fn grant(&self, audience: &str) -> Grant {
        let Some(grant) = self.grants.iter().find(|grant| grant.audience == audience) else {
            return Grant::Missing;
        };
        if grant.access.expires_at <= self.now && !grant.refreshable {
            return Grant::Over;
        }
        Grant::Held(grant.access.clone())
    }

    /// The token the session held for `audience` at the read, expired or
    /// not.
    #[cfg(test)]
    pub(crate) fn access(&self, audience: &str) -> Option<Access> {
        self.grants
            .iter()
            .find(|grant| grant.audience == audience)
            .map(|grant| grant.access.clone())
    }
}

impl fmt::Debug for View {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("View")
            .field("kind", &self.kind)
            .field("external", &self.external)
            .finish_non_exhaustive()
    }
}

/// What a renewal reads under the session's renewal lock: the token it may
/// renew, the refresh token to renew it with, and the person it must stay
/// with.
pub(crate) struct RenewalRead {
    pub(crate) now: Instant,
    pub(crate) access: Access,
    pub(crate) refresh_token: RefreshToken,
    pub(crate) subject: String,
}

/// The renewal lock of one session, held while its tokens are renewed, so
/// one renewal runs at a time.
pub struct RenewalGuard {
    _held: RenewalHeld,
}

/// What a renewal guard holds, for as long as it is not dropped.
#[allow(dead_code)]
enum RenewalHeld {
    Memory(tokio::sync::OwnedMutexGuard<()>),
    Postgres(Box<crate::store_postgres::RenewalLock>),
}

/// The choice lock of one session, held while its chosen party changes, so
/// one change runs at a time.
pub struct ChoiceGuard {
    _held: tokio::sync::OwnedMutexGuard<()>,
}

/// Replica-local locks keyed by session: the choice locks, and the queue of
/// renewals of one session in the PostgreSQL backend. An entry lives only
/// while a holder of its key waits or runs: the table holds no lock of its
/// own, and a session that ends loses its entry, so a later holder of the
/// same key takes a fresh lock.
pub(crate) struct KeyLocks<K>(Mutex<HashMap<K, std::sync::Weak<tokio::sync::Mutex<()>>>>);

impl<K> Default for KeyLocks<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: Copy + Eq + std::hash::Hash> KeyLocks<K> {
    /// The lock of `key`, shared with every holder of it waiting or running.
    pub(crate) fn of(&self, key: &K) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = lock(&self.0);
        locks.retain(|_, held| held.strong_count() > 0);
        if let Some(held) = locks.get(key).and_then(std::sync::Weak::upgrade) {
            return held;
        }
        let fresh = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(*key, Arc::downgrade(&fresh));
        fresh
    }

    /// Forget the lock of a session that ended. A change still holding it
    /// keeps it, and finds no session at its read.
    fn forget(&self, key: &K) {
        lock(&self.0).remove(key);
    }

    #[cfg(test)]
    fn live(&self) -> usize {
        lock(&self.0)
            .values()
            .filter(|held| held.strong_count() > 0)
            .count()
    }
}

/// An access token and when it expires.
#[derive(Clone, Debug)]
pub struct Access {
    pub token: BearerToken,
    pub expires_at: Instant,
    pub issued_at: Instant,
    /// When the session may ask the issuer again, after a failure to reach it.
    pub retry_after: Option<Instant>,
}

impl Access {
    /// When the token is due for renewal: `renew_before` ahead of its expiry,
    /// or half its lifetime ahead when the issuer issues shorter tokens.
    #[must_use]
    pub fn renew_at(&self, renew_before: Duration) -> Instant {
        let lifetime = self.expires_at.saturating_duration_since(self.issued_at);
        let span = renew_before.min(lifetime / 2);
        self.expires_at.checked_sub(span).unwrap_or(self.issued_at)
    }
}

/// The store refused to hold another entry.
#[derive(Debug, Eq, PartialEq)]
pub struct Exhausted;

/// The store could not be reached. Every call that reaches the backend can
/// answer it, and a door that meets it fails closed. The in-memory backend
/// fails only when a test asks it to.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StoreError {
    #[error("the session store is unavailable")]
    Unavailable,
}

/// What storing a chosen party did.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ChoiceStored {
    /// The choice is stored.
    Stored,
    /// The session is gone.
    Gone,
    /// Another change of the session went first: the stored choice is no
    /// longer the one the change read.
    Changed,
}

/// The person's sessions an insert ended to keep their share. They stay
/// ended: the caller revokes their refresh tokens at the issuer.
#[must_use]
pub struct Replaced(Vec<Session>);

impl fmt::Debug for Replaced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Replaced")
            .field("sessions", &self.0.len())
            .finish()
    }
}

impl Replaced {
    /// How many sessions the insert ended.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The sessions the insert ended, whose refresh tokens are still live at
    /// the issuer until the caller revokes them.
    pub fn sessions(&self) -> impl Iterator<Item = &Session> {
        self.0.iter()
    }
}

type Key = SessionKey;

/// A live credential can name several sessions. The review door refuses the
/// ambiguity without choosing a session or parsing the credential.
pub(crate) enum ReviewMatch {
    Missing,
    Ambiguous,
    One(SessionKey, Box<View>),
}

type BearerDigest = [u8; 32];

struct ReviewIndex {
    audience: String,
    by_bearer: HashMap<BearerDigest, BTreeMap<Key, Instant>>,
    by_session: HashMap<Key, BTreeSet<BearerDigest>>,
}

impl ReviewIndex {
    fn remember(&mut self, key: Key, token: &BearerToken, expires_at: Instant) {
        let digest = digest(&bearer_text(token));
        self.by_bearer
            .entry(digest)
            .or_default()
            .insert(key, expires_at);
        self.by_session.entry(key).or_default().insert(digest);
    }

    fn remove(&mut self, key: &Key) {
        if let Some(digests) = self.by_session.remove(key) {
            for digest in digests {
                if let Some(entries) = self.by_bearer.get_mut(&digest) {
                    entries.remove(key);
                    if entries.is_empty() {
                        self.by_bearer.remove(&digest);
                    }
                }
            }
        }
    }

    fn reap(&mut self, now: Instant) {
        self.by_bearer.retain(|digest, entries| {
            entries.retain(|key, expires_at| {
                if *expires_at > now {
                    return true;
                }
                if let Some(digests) = self.by_session.get_mut(key) {
                    digests.remove(digest);
                    if digests.is_empty() {
                        self.by_session.remove(key);
                    }
                }
                false
            });
            !entries.is_empty()
        });
    }
}

/// The sessions, and for each person the keys of their sessions, so a
/// sign-in finds a person's share without walking the store.
#[derive(Default)]
struct Sessions {
    entries: HashMap<Key, Session>,
    by_person: HashMap<(String, String), Vec<Key>>,
    /// The last time a full store was swept for sessions that are over, so
    /// sign-ins into a full store do not each walk it.
    last_sweep: Option<Instant>,
    review: Option<ReviewIndex>,
}

impl Sessions {
    fn person(session: &Session) -> (String, String) {
        (session.issuer.clone(), session.subject.clone())
    }

    fn add(&mut self, key: Key, session: Session) {
        if let Some(review) = &mut self.review {
            if let Some(grant) = session
                .audiences
                .iter()
                .find(|grant| grant.audience == review.audience)
            {
                review.remember(key, &grant.access_token, grant.expires_at);
            }
        }
        self.by_person
            .entry(Self::person(&session))
            .or_default()
            .push(key);
        self.entries.insert(key, session);
    }

    /// Every way a session ends comes here. Its call passes end once the
    /// store's lock is let go.
    fn take(&mut self, key: &Key) -> Option<Session> {
        let session = self.entries.remove(key)?;
        if let Some(review) = &mut self.review {
            review.remove(key);
        }
        let person = Self::person(&session);
        if let Some(keys) = self.by_person.get_mut(&person) {
            keys.retain(|held| held != key);
            if keys.is_empty() {
                self.by_person.remove(&person);
            }
        }
        Some(session)
    }

    /// Take each session behind `keys` that is still held.
    fn take_all(&mut self, keys: &[Key]) -> Vec<(Key, Session)> {
        keys.iter()
            .filter_map(|key| self.take(key).map(|session| (*key, session)))
            .collect()
    }
}

/// The test switches of the in-memory backend: the next call, or every
/// call, that reaches it answers [`StoreError`], and a hook runs between the
/// question and the answer of the next [`Store::ended_among`].
#[cfg(test)]
#[derive(Default)]
struct Failing {
    next: std::sync::atomic::AtomicBool,
    every: std::sync::atomic::AtomicBool,
    before_ended_among: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// Run a future of the in-memory store, which answers without waiting, to
/// its end. For test code that cannot await, such as an audit write hook.
#[cfg(test)]
pub(crate) fn at_once<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("the in-memory store answers at once"),
    }
}

pub struct Store {
    clock: Arc<dyn Clock>,
    backend: Backend,
    maximum_sessions: usize,
    maximum_pending: usize,
    /// How long a session may go unused, when bounded.
    idle_lifetime: Option<Duration>,
    /// The audience whose access tokens the review door finds sessions by.
    review_audience: Option<String>,
    /// Where the refresh tokens of sessions that end without a sign-out go.
    ended: Option<EndedSessions>,
    expiry_journal: Option<Arc<Journal>>,
    /// The call passes minted for the sessions, which end with them.
    passes: Mutex<Option<Arc<PassTable>>>,
    choices: KeyLocks<Key>,
    /// How many reads the store has answered, which the read-count tests pin.
    #[cfg(test)]
    reads: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    failing: Failing,
}

/// What holds the rows: memory, for tests, or the service's PostgreSQL
/// database.
enum Backend {
    Memory(Box<Memory>),
    Postgres(Box<crate::store_postgres::Postgres>),
}

/// The in-memory backend: nothing survives a restart.
#[derive(Default)]
struct Memory {
    sessions: Mutex<Sessions>,
    pending: Mutex<HashMap<[u8; 32], PendingSignIn>>,
    /// How many sessions the store has admitted, which orders them.
    admitted: AtomicU64,
}

/// How often a full store is swept for sessions that are over.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// The idle bound the PostgreSQL backend applies when none is configured:
/// longer than any session lasts.
const UNBOUNDED_IDLE: Duration = Duration::from_secs(u32::MAX as u64);

impl Store {
    /// A store whose rows live in memory, for tests: a restart loses them.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, maximum_sessions: usize, maximum_pending: usize) -> Self {
        Self::with_backend(
            clock,
            Backend::Memory(Box::default()),
            maximum_sessions,
            maximum_pending,
        )
    }

    /// A store whose rows live, sealed, in the service's PostgreSQL database.
    pub(crate) fn postgres(
        clock: Arc<dyn Clock>,
        backend: crate::store_postgres::Postgres,
        maximum_sessions: usize,
        maximum_pending: usize,
    ) -> Self {
        Self::with_backend(
            clock,
            Backend::Postgres(Box::new(backend)),
            maximum_sessions,
            maximum_pending,
        )
    }

    fn with_backend(
        clock: Arc<dyn Clock>,
        backend: Backend,
        maximum_sessions: usize,
        maximum_pending: usize,
    ) -> Self {
        Self {
            clock,
            backend,
            maximum_sessions,
            maximum_pending,
            idle_lifetime: None,
            review_audience: None,
            ended: None,
            expiry_journal: None,
            passes: Mutex::new(None),
            choices: KeyLocks::default(),
            #[cfg(test)]
            reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            failing: Failing::default(),
        }
    }

    /// The idle bound the PostgreSQL backend applies.
    fn idle(&self) -> Duration {
        self.idle_lifetime.unwrap_or(UNBOUNDED_IDLE)
    }

    /// The PostgreSQL backend, for tests that reach its connections.
    #[cfg(all(test, feature = "postgres-test"))]
    pub(crate) fn postgres_backend(&self) -> Option<&Postgres> {
        match &self.backend {
            Backend::Memory(_) => None,
            Backend::Postgres(postgres) => Some(postgres),
        }
    }

    /// Whether the store can be reached: what readiness reports.
    pub(crate) async fn ready(&self) -> bool {
        if self.reach().is_err() {
            return false;
        }
        match &self.backend {
            Backend::Memory(_) => true,
            Backend::Postgres(postgres) => postgres.ready().await,
        }
    }

    /// The store could not be reached while it held `tokens` that it may not
    /// hold any more: they are queued for revocation, and the failure is
    /// logged here, once, with no value.
    fn unavailable(&self, tokens: Vec<(String, Vec<RefreshToken>)>) -> StoreError {
        tracing::error!("the session store is unavailable");
        self.revoke_all_later(tokens)
    }

    /// A cleanup batch failed while it held `tokens`: they are queued for
    /// revocation, and the failure is logged here, once, with no value. A
    /// failure at or after the batch's `deadline` is logged as the batch
    /// running out of time.
    fn batch_failed(
        &self,
        deadline: tokio::time::Instant,
        tokens: Vec<(String, Vec<RefreshToken>)>,
    ) -> StoreError {
        if tokio::time::Instant::now() < deadline {
            return self.unavailable(tokens);
        }
        tracing::error!("a session store cleanup batch ran out of time");
        self.revoke_all_later(tokens)
    }

    fn revoke_all_later(&self, tokens: Vec<(String, Vec<RefreshToken>)>) -> StoreError {
        for (kind, tokens) in tokens {
            self.revoke_later(&kind, tokens);
        }
        StoreError::Unavailable
    }

    /// How many choice locks this replica holds for changes waiting or
    /// running.
    #[cfg(test)]
    pub(crate) fn choice_entries(&self) -> usize {
        self.choices.live()
    }

    /// Count one read of the store.
    fn count_read(&self) {
        #[cfg(test)]
        self.reads.fetch_add(1, Ordering::SeqCst);
    }

    /// How many reads the store has answered.
    #[cfg(test)]
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// Reach the backend: the one place a store call fails. The failure is
    /// logged here, once, with no value.
    fn reach(&self) -> Result<(), StoreError> {
        #[cfg(test)]
        if self.failing.every.load(Ordering::SeqCst)
            || self.failing.next.swap(false, Ordering::SeqCst)
        {
            tracing::error!("the session store is unavailable");
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    /// Make the next call that reaches the backend answer [`StoreError`].
    #[cfg(test)]
    pub(crate) fn fail_next(&self) {
        self.failing.next.store(true, Ordering::SeqCst);
    }

    /// Make every call that reaches the backend answer [`StoreError`], or
    /// stop doing so.
    #[cfg(test)]
    pub(crate) fn fail_every(&self, failing: bool) {
        self.failing.every.store(failing, Ordering::SeqCst);
    }

    /// Run `hook` between the question and the answer of the next
    /// [`Store::ended_among`].
    #[cfg(test)]
    pub(crate) fn before_next_ended_among(&self, hook: impl FnOnce() + Send + 'static) {
        *lock(&self.failing.before_ended_among) = Some(Box::new(hook));
    }

    /// End the call passes of each session with it, and the passes of
    /// sessions already gone at each reap.
    pub fn attach_passes(&self, passes: Arc<PassTable>) {
        *lock(&self.passes) = Some(passes);
    }

    fn passes(&self) -> Option<Arc<PassTable>> {
        lock(&self.passes).clone()
    }

    /// End the call passes and forget the choice locks of the sessions
    /// behind `keys`, once their removal returned and under no lock of the
    /// store.
    fn end_passes<'a>(&self, keys: impl IntoIterator<Item = &'a Key>) {
        let passes = self.passes();
        for key in keys {
            self.choices.forget(key);
            if let Some(passes) = &passes {
                passes.revoke_session(key);
            }
        }
    }

    /// Finish sessions that ended without a sign-out: their passes end, their
    /// refresh tokens are queued, and an external one's end is journaled.
    fn finish_expired(&self, ended: &[(Key, Session)]) {
        self.end_passes(ended.iter().map(|(key, _)| key));
        for (_, session) in ended {
            self.expire(session);
        }
    }

    /// Enable the review index before the store starts admitting sessions.
    #[must_use]
    pub(crate) fn with_review_audience(mut self, audience: Option<&str>) -> Self {
        self.review_audience = audience.map(str::to_owned);
        if let Backend::Memory(memory) = &mut self.backend {
            memory
                .sessions
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .review = audience.map(|audience| ReviewIndex {
                audience: audience.to_owned(),
                by_bearer: HashMap::new(),
                by_session: HashMap::new(),
            });
        }
        self
    }

    /// End a session that no request has presented for `lifetime`.
    #[must_use]
    pub fn with_idle_lifetime(mut self, lifetime: Duration) -> Self {
        self.idle_lifetime = Some(lifetime);
        self
    }

    /// Hand the refresh tokens of sessions that end without a sign-out
    /// (expiry, eviction) to `ended`.
    #[must_use]
    pub fn with_ended_sessions(mut self, ended: EndedSessions) -> Self {
        self.ended = Some(ended);
        self
    }

    pub(crate) fn with_expiry_journal(mut self, journal: Arc<Journal>) -> Self {
        self.expiry_journal = Some(journal);
        self
    }

    fn expire(&self, session: &Session) {
        self.release(session);
        if let Some(journal) = self.expiry_journal.as_ref().filter(|_| session.external) {
            let journal = journal.clone();
            let issuer = session.issuer.clone();
            let subject = session.subject.clone();
            let kind = session.kind.clone();
            tokio::spawn(async move { journal.session_ended(&issuer, &subject, &kind).await });
        }
    }

    /// Queue the refresh tokens of `session`, which ended without a sign-out,
    /// for revocation at the issuer.
    pub fn release(&self, session: &Session) {
        self.revoke_later(&session.kind, session.refresh_tokens());
    }

    /// The clock the store reads, for what expires beside its sessions.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }

    /// The store's own reading of the clock.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Whether `session` is past its absolute deadline or unused for too long.
    fn over(&self, session: &Session, now: Instant) -> bool {
        session.deadline <= now
            || self
                .idle_lifetime
                .is_some_and(|idle| now.saturating_duration_since(session.last_seen) >= idle)
    }

    /// Queue `tokens`, issued to a client of `kind`, for revocation at the
    /// issuer, off the request path. Returns whether they were queued: a full
    /// queue drops them, and the drop is logged and counted.
    pub fn revoke_later(&self, kind: &str, tokens: Vec<RefreshToken>) -> bool {
        if tokens.is_empty() {
            return true;
        }
        match &self.ended {
            Some(ended) => ended.revoke(kind, tokens),
            None => {
                tracing::error!("no revocation queue is attached to the session store");
                false
            }
        }
    }

    /// Queue the refresh tokens the finished hops of `pending` obtained.
    pub fn release_pending(&self, pending: &PendingSignIn) {
        self.revoke_later(&pending.kind, pending.refresh_tokens());
    }

    /// Hold `pending` under `cookie` for `lifetime`. Sign-ins that expired
    /// while the store was full are dropped and their refresh tokens queued
    /// for revocation.
    pub async fn begin_sign_in(
        &self,
        cookie: &str,
        pending: PendingSignIn,
        lifetime: Duration,
    ) -> Result<Result<(), Exhausted>, StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                return self
                    .begin_sign_in_postgres(postgres, cookie, &pending, lifetime)
                    .await
            }
        };
        let mut pending = pending;
        let now = self.now();
        pending.expires_at = Some(now + lifetime);
        let mut entries = lock(&memory.pending);
        let mut dropped = Vec::new();
        if entries.len() >= self.maximum_pending {
            Self::take_expired_pending(&mut entries, now, &mut dropped);
        }
        let outcome = if entries.len() >= self.maximum_pending {
            Err(Exhausted)
        } else {
            entries.insert(digest(cookie), pending);
            Ok(())
        };
        drop(entries);
        for entry in &dropped {
            self.release_pending(entry);
        }
        Ok(outcome)
    }

    fn take_expired_pending(
        entries: &mut HashMap<[u8; 32], PendingSignIn>,
        now: Instant,
        taken: &mut Vec<PendingSignIn>,
    ) {
        let expired: Vec<[u8; 32]> = entries
            .iter()
            .filter(|(_, entry)| entry.expires_at.is_none_or(|end| end <= now))
            .map(|(key, _)| *key)
            .collect();
        taken.extend(expired.iter().filter_map(|key| entries.remove(key)));
    }

    /// Remove and return the pending sign-in behind `cookie`. A sign-in
    /// cookie is good for one callback, whatever that callback carries. One
    /// that expired is not returned: its refresh tokens are queued for
    /// revocation.
    pub async fn finish_sign_in(&self, cookie: &str) -> Result<Option<PendingSignIn>, StoreError> {
        self.reach()?;
        let taken = match &self.backend {
            Backend::Memory(memory) => {
                lock(&memory.pending)
                    .remove(&digest(cookie))
                    .map(|pending| {
                        let now = self.now();
                        let live = pending.expires_at.is_some_and(|end| end > now);
                        (pending, live)
                    })
            }
            Backend::Postgres(postgres) => self.take_sign_in_postgres(postgres, cookie).await?,
        };
        let Some((pending, live)) = taken else {
            return Ok(None);
        };
        if live {
            Ok(Some(pending))
        } else {
            self.release_pending(&pending);
            Ok(None)
        }
    }

    /// Remove the pending sign-in behind `cookie`, live or expired, and queue
    /// its refresh tokens for revocation.
    pub async fn abandon_sign_in(&self, cookie: &str) -> Result<(), StoreError> {
        self.reach()?;
        let pending = match &self.backend {
            Backend::Memory(memory) => lock(&memory.pending).remove(&digest(cookie)),
            Backend::Postgres(postgres) => self
                .take_sign_in_postgres(postgres, cookie)
                .await?
                .map(|(pending, _)| pending),
        };
        if let Some(pending) = pending {
            self.release_pending(&pending);
        }
        Ok(())
    }

    /// Remove every sign-in and session that is over, queue their refresh
    /// tokens for revocation, end the call passes of sessions that are gone,
    /// and let go the call passes past their deadline. Called on a timer, so
    /// tokens of sign-ins nobody returns to, and of sessions nobody presents
    /// again, do not wait for the store to fill. Returns how many sign-ins
    /// and sessions ended.
    ///
    /// The three parts are independent: a store failure skips a part that
    /// needs the store, and the passes past their deadline still go.
    pub async fn reap(&self) -> (usize, usize) {
        let ended = match &self.backend {
            Backend::Memory(memory) => self.sweep_over(memory),
            Backend::Postgres(postgres) => self.sweep_postgres(postgres).await,
        }
        .unwrap_or_default();
        if let Some(passes) = self.passes() {
            // A pass minted while its session ended outlives it until here.
            // The store names the sessions that are gone, never the ones to
            // keep: a pass minted for a new session while the question is
            // asked is not named, so it stays.
            let held = passes.sessions();
            if let Ok(gone) = self.ended_among(&held).await {
                for key in &gone {
                    passes.revoke_session(key);
                }
            }
            // Passes past their deadline end here, so their end is written
            // even when no call presents them again.
            passes.reap();
        }
        ended
    }

    /// Take every sign-in and session that is over, queue their refresh
    /// tokens and end their passes. Returns how many of each ended.
    fn sweep_over(&self, memory: &Memory) -> Result<(usize, usize), StoreError> {
        self.reach()?;
        let now = self.now();
        let mut expired_sign_ins = Vec::new();
        Self::take_expired_pending(&mut lock(&memory.pending), now, &mut expired_sign_ins);
        for entry in &expired_sign_ins {
            self.release_pending(entry);
        }
        let ended = {
            let mut sessions = lock(&memory.sessions);
            sessions.last_sweep = Some(now);
            let over = self.over_keys(&sessions, now);
            let ended = sessions.take_all(&over);
            if let Some(review) = &mut sessions.review {
                review.reap(now);
            }
            ended
        };
        self.finish_expired(&ended);
        Ok((expired_sign_ins.len(), ended.len()))
    }

    /// Which of the sessions behind `keys` the store no longer holds live:
    /// gone, or over and not yet removed.
    pub(crate) async fn ended_among(
        &self,
        keys: &[SessionKey],
    ) -> Result<Vec<SessionKey>, StoreError> {
        self.reach()?;
        #[cfg(test)]
        {
            let hook = lock(&self.failing.before_ended_among).take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => return self.ended_among_postgres(postgres, keys).await,
        };
        let now = self.now();
        let sessions = lock(&memory.sessions);
        Ok(keys
            .iter()
            .filter(|key| {
                sessions
                    .entries
                    .get(key)
                    .is_none_or(|session| self.over(session, now))
            })
            .copied()
            .collect())
    }

    /// The keys of the sessions that are over.
    fn over_keys(&self, sessions: &Sessions, now: Instant) -> Vec<Key> {
        sessions
            .entries
            .iter()
            .filter(|(_, held)| self.over(held, now))
            .map(|(key, _)| *key)
            .collect()
    }

    /// Remove every session that is over from a full store, at most once per
    /// [`SWEEP_INTERVAL`], and return them.
    fn sweep(&self, sessions: &mut Sessions, now: Instant) -> Vec<(Key, Session)> {
        if sessions
            .last_sweep
            .is_some_and(|last| now < last + SWEEP_INTERVAL)
        {
            return Vec::new();
        }
        sessions.last_sweep = Some(now);
        let over = self.over_keys(sessions, now);
        sessions.take_all(&over)
    }

    /// Admit `session` under `key`. The person's own share is made first:
    /// their sessions that are over go, and at [`MAXIMUM_SESSIONS_PER_PERSON`]
    /// their oldest one ends. Only then is the store's own bound checked, and
    /// a full store first drops every session that is over, so a person signing
    /// in again never takes another slot. A refused insert ends only sessions
    /// that were over anyway; an admitted one returns the live sessions it
    /// ended. Insert is the last fallible step of a sign-in, because nothing
    /// brings an ended session back.
    pub async fn insert(
        &self,
        key: &SessionKey,
        session: Session,
    ) -> Result<Result<Replaced, Exhausted>, StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                return self.insert_postgres(postgres, key, &session).await;
            }
        };
        let mut session = session;
        let now = self.now();
        if session.external && session.deadline <= now {
            return Ok(Err(Exhausted));
        }
        session.last_seen = now;
        let person = Sessions::person(&session);
        let mut sessions = lock(&memory.sessions);
        let mut over = Vec::new();
        let mut held: Vec<(u64, Key)> = Vec::new();
        for key in sessions.by_person.get(&person).cloned().unwrap_or_default() {
            let Some(candidate) = sessions.entries.get(&key) else {
                continue;
            };
            if self.over(candidate, now) {
                over.extend(sessions.take(&key).map(|session| (key, session)));
            } else {
                held.push((candidate.admitted, key));
            }
        }
        held.sort_unstable();
        let mut excess = (held.len() + 1).saturating_sub(MAXIMUM_SESSIONS_PER_PERSON);
        if sessions.entries.len() - excess >= self.maximum_sessions {
            over.extend(self.sweep(&mut sessions, now));
            held.retain(|(_, key)| sessions.entries.contains_key(key));
            excess = (held.len() + 1).saturating_sub(MAXIMUM_SESSIONS_PER_PERSON);
        }
        let outcome = if sessions.entries.len() - excess >= self.maximum_sessions {
            Err(Exhausted)
        } else {
            let replaced: Vec<Key> = held.into_iter().take(excess).map(|(_, key)| key).collect();
            let replaced = sessions.take_all(&replaced);
            session.admitted = memory.admitted.fetch_add(1, Ordering::Relaxed);
            sessions.add(*key, session);
            Ok(replaced)
        };
        drop(sessions);
        self.finish_expired(&over);
        Ok(outcome.map(|replaced| {
            self.end_passes(replaced.iter().map(|(key, _)| key));
            Replaced(replaced.into_iter().map(|(_, session)| session).collect())
        }))
    }

    /// The live session behind `key`, read at one instant. With `touch` the
    /// request counts as using it; a use that is not the person's own, such
    /// as a function host swapping a call pass, does not keep the session
    /// from going idle. A session past its absolute deadline or unused for
    /// the idle lifetime is removed, its refresh tokens queued for
    /// revocation, and not returned.
    pub async fn read(&self, key: &SessionKey, touch: bool) -> Result<Option<View>, StoreError> {
        self.count_read();
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                return match self.read_postgres(postgres, key, touch).await? {
                    Some(session) => self.view_of(&session).map(Some),
                    None => Ok(None),
                };
            }
        };
        let key = *key;
        let now = self.now();
        let mut sessions = lock(&memory.sessions);
        let Some(session) = sessions.entries.get(&key) else {
            return Ok(None);
        };
        if self.over(session, now) {
            self.end(sessions, &key);
            return Ok(None);
        }
        let Some(session) = sessions.entries.get_mut(&key) else {
            return Ok(None);
        };
        if touch {
            session.last_seen = now;
        }
        Ok(Some(Self::view(session, now)))
    }

    /// Find a still-valid Casework credential, and the one live session that
    /// holds it, in one read without touching last-seen. A session past its
    /// idle or absolute deadline ends here as on a cookie read.
    pub(crate) async fn review_read(&self, bearer: &str) -> Result<ReviewMatch, StoreError> {
        self.count_read();
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                return self.review_read_postgres(postgres, bearer).await
            }
        };
        let now = self.now();
        let mut sessions = lock(&memory.sessions);
        let Some(candidates) = sessions
            .review
            .as_ref()
            .and_then(|review| review.by_bearer.get(&digest(bearer)))
        else {
            return Ok(ReviewMatch::Missing);
        };
        let mut holders = Vec::new();
        let mut over = Vec::new();
        for (key, expires_at) in candidates {
            if let Some(session) = sessions.entries.get(key) {
                if self.over(session, now) {
                    over.push(*key);
                } else if *expires_at > now {
                    holders.push(*key);
                }
            }
        }
        let found = match holders.as_slice() {
            [] => ReviewMatch::Missing,
            [key] => ReviewMatch::One(*key, Box::new(Self::view(&sessions.entries[key], now))),
            _ => ReviewMatch::Ambiguous,
        };
        let ended = sessions.take_all(&over);
        drop(sessions);
        self.finish_expired(&ended);
        Ok(found)
    }

    fn view(session: &Session, now: Instant) -> View {
        View {
            kind: session.kind.clone(),
            external: session.external,
            issuer: session.issuer.clone(),
            subject: session.subject.clone(),
            claims: session.claims.clone(),
            acting_for: session.acting_for.clone(),
            now,
            grants: session
                .audiences
                .iter()
                .map(|grant| ViewGrant {
                    audience: grant.audience.clone(),
                    access: Self::access_from_grant(session, grant),
                    refreshable: grant.refresh_token.is_some(),
                })
                .collect(),
        }
    }

    /// Take the session behind `key` out of `sessions` and expire it once
    /// the lock is let go.
    fn end(&self, mut sessions: MutexGuard<'_, Sessions>, key: &Key) {
        let ended = sessions.take_all(&[*key]);
        drop(sessions);
        self.finish_expired(&ended);
    }

    /// End the session behind `key`, which a door found holding an expired
    /// token it cannot renew. Its refresh tokens are queued for revocation,
    /// as for any session that ends without a sign-out.
    pub(crate) async fn end_expired(&self, key: &SessionKey) -> Result<(), StoreError> {
        self.reach()?;
        match &self.backend {
            Backend::Memory(memory) => self.end(lock(&memory.sessions), key),
            Backend::Postgres(postgres) => {
                self.remove_postgres(postgres, key, true).await.map(drop)?
            }
        }
        Ok(())
    }

    /// The renewal lock the in-memory backend holds for the session behind
    /// `key`, if the session is held.
    fn memory_renewal(memory: &Memory, key: &SessionKey) -> Option<Arc<tokio::sync::Mutex<()>>> {
        lock(&memory.sessions)
            .entries
            .get(key)
            .map(|session| session.renewal.clone())
    }

    /// The session's renewal lock, when no other renewal holds it.
    pub(crate) async fn try_lock_renewal(
        &self,
        key: &SessionKey,
    ) -> Result<Option<RenewalGuard>, StoreError> {
        self.reach()?;
        let held = match &self.backend {
            Backend::Memory(memory) => Self::memory_renewal(memory, key)
                .and_then(|renewal| renewal.try_lock_owned().ok())
                .map(RenewalHeld::Memory),
            Backend::Postgres(postgres) => postgres
                .try_renewal(&key.0)
                .await
                .map_err(|_| self.unavailable(Vec::new()))?
                .map(|lock| RenewalHeld::Postgres(Box::new(lock))),
        };
        Ok(held.map(|held| RenewalGuard { _held: held }))
    }

    /// The session's renewal lock, waited for until `until`. Nothing is
    /// answered when the session is gone or the wait ran out.
    pub(crate) async fn lock_renewal(
        &self,
        key: &SessionKey,
        until: tokio::time::Instant,
    ) -> Result<Option<RenewalGuard>, StoreError> {
        self.reach()?;
        let held = match &self.backend {
            Backend::Memory(memory) => {
                let Some(renewal) = Self::memory_renewal(memory, key) else {
                    return Ok(None);
                };
                tokio::time::timeout_at(until, renewal.lock_owned())
                    .await
                    .ok()
                    .map(RenewalHeld::Memory)
            }
            Backend::Postgres(postgres) => postgres
                .wait_renewal(&key.0, until)
                .await
                .map_err(|_| self.unavailable(Vec::new()))?
                .map(|lock| RenewalHeld::Postgres(Box::new(lock))),
        };
        Ok(held.map(|held| RenewalGuard { _held: held }))
    }

    /// The session's choice lock, from this replica's table, whatever holds
    /// the session. A session that is gone has no change to order: the read
    /// under the lock finds no session.
    pub(crate) async fn lock_choice(&self, key: &SessionKey) -> ChoiceGuard {
        let choice = self.choices.of(key);
        ChoiceGuard {
            _held: choice.lock_owned().await,
        }
    }

    /// Store `choice` as the party the person acts for on a live session,
    /// only while the stored choice is still `expected`, the one the change
    /// read and journaled as previous.
    ///
    /// A session absent or past its absolute or idle deadline is gone, and
    /// an ended one is removed and expired before answering.
    pub(crate) async fn set_acting_for(
        &self,
        key: &SessionKey,
        expected: Option<&ActingForContext>,
        choice: ActingForContext,
    ) -> Result<ChoiceStored, StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                let mut client = self.connection(postgres).await?;
                let expected = expected.map(acting_for_payload);
                return match postgres::set_acting_for(
                    &mut client,
                    postgres.keys(),
                    &key.0,
                    self.idle(),
                    expected.as_ref(),
                    acting_for_payload(&choice),
                )
                .await
                {
                    Ok(postgres::SetActingFor::Stored) => Ok(ChoiceStored::Stored),
                    Ok(postgres::SetActingFor::SessionGone) => Ok(ChoiceStored::Gone),
                    Ok(postgres::SetActingFor::Changed) => Ok(ChoiceStored::Changed),
                    Err(_) => Err(self.unavailable(Vec::new())),
                };
            }
        };
        let Some(stored) = self.live_mut(memory, key, |session| {
            if session.acting_for.as_ref() != expected {
                return ChoiceStored::Changed;
            }
            session.acting_for = Some(choice);
            ChoiceStored::Stored
        }) else {
            return Ok(ChoiceStored::Gone);
        };
        Ok(stored)
    }

    /// Atomically clear the party the person chose to act for on a live
    /// session, returning the pair that was removed.
    ///
    /// Answers `None` if the session is absent or past its absolute or idle
    /// deadline (removing and expiring an ended session before answering),
    /// `Some(None)` if the live session held no choice, and `Some(Some(pair))`
    /// if `pair` was removed.
    pub(crate) async fn clear_acting_for(
        &self,
        key: &SessionKey,
    ) -> Result<Option<Option<ActingForContext>>, StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                let mut client = self.connection(postgres).await?;
                return match postgres::clear_acting_for(
                    &mut client,
                    postgres.keys(),
                    &key.0,
                    self.idle(),
                )
                .await
                {
                    Ok(postgres::ClearActingFor::Cleared(pair)) => {
                        Ok(Some(Some(acting_for_of(pair))))
                    }
                    Ok(postgres::ClearActingFor::NothingStored) => Ok(Some(None)),
                    Ok(postgres::ClearActingFor::SessionGone) => Ok(None),
                    Err(_) => Err(self.unavailable(Vec::new())),
                };
            }
        };
        Ok(self.live_mut(memory, key, |session| session.acting_for.take()))
    }

    /// Apply `change` to the live session behind `key`. A session past its
    /// absolute or idle deadline is removed and expired, and nothing is
    /// answered.
    fn live_mut<T>(
        &self,
        memory: &Memory,
        key: &SessionKey,
        change: impl FnOnce(&mut Session) -> T,
    ) -> Option<T> {
        let key = *key;
        let mut sessions = lock(&memory.sessions);
        let now = self.now();
        if self.over(sessions.entries.get(&key)?, now) {
            self.end(sessions, &key);
            return None;
        }
        sessions.entries.get_mut(&key).map(change)
    }

    fn access_from_grant(session: &Session, grant: &AudienceGrant) -> Access {
        Access {
            token: grant.access_token.clone(),
            expires_at: grant.expires_at,
            issued_at: grant.issued_at,
            retry_after: session.backoff.map(|backoff| backoff.retry_after),
        }
    }

    /// What a renewal of `audience` reads under the session's renewal lock.
    /// A session that is over ends here as on any read. Nothing is answered
    /// when the session, its token for `audience` or its refresh token is
    /// gone.
    pub(crate) async fn renewal_read(
        &self,
        key: &SessionKey,
        audience: &str,
    ) -> Result<Option<RenewalRead>, StoreError> {
        self.count_read();
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                let Some(session) = self.read_postgres(postgres, key, false).await? else {
                    return Ok(None);
                };
                return self.renewal_read_of(&session, audience);
            }
        };
        let key = *key;
        let now = self.now();
        let sessions = lock(&memory.sessions);
        let Some(session) = sessions.entries.get(&key) else {
            return Ok(None);
        };
        if self.over(session, now) {
            self.end(sessions, &key);
            return Ok(None);
        }
        Ok(session
            .audiences
            .iter()
            .find(|grant| grant.audience == audience)
            .and_then(|grant| {
                Some(RenewalRead {
                    now,
                    access: Self::access_from_grant(session, grant),
                    refresh_token: grant.refresh_token.clone()?,
                    subject: session.subject.clone(),
                })
            }))
    }

    /// Store a renewal for `audience`: the new access token and expiry, and
    /// the rotated refresh token when the issuer rotated it. When the session or
    /// the audience is gone the renewal is handed back, so the caller can
    /// revoke the rotated refresh token it carries.
    pub async fn apply_renewed(
        &self,
        key: &SessionKey,
        audience: &str,
        renewed: Renewed,
    ) -> Result<Result<(), Renewed>, StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                return self
                    .apply_renewed_postgres(postgres, key, audience, renewed)
                    .await
            }
        };
        let key = *key;
        let mut sessions = lock(&memory.sessions);
        let now = self.now();
        let Some(session) = sessions.entries.get(&key) else {
            return Ok(Err(renewed));
        };
        if self.over(session, now) {
            self.end(sessions, &key);
            return Ok(Err(renewed));
        }
        let Sessions {
            entries, review, ..
        } = &mut *sessions;
        let Some(session) = entries.get_mut(&key) else {
            return Ok(Err(renewed));
        };
        let Some(grant) = session
            .audiences
            .iter_mut()
            .find(|grant| grant.audience == audience)
        else {
            return Ok(Err(renewed));
        };
        grant.access_token = renewed.access_token;
        grant.expires_at = renewed.expires_at;
        grant.issued_at = now;
        if let Some(review) = review.as_mut().filter(|review| review.audience == audience) {
            review.remember(key, &grant.access_token, grant.expires_at);
        }
        if renewed.refresh_token.is_some() {
            grant.refresh_token = renewed.refresh_token;
        }
        session.backoff = None;
        Ok(Ok(()))
    }

    /// Record that the issuer could not be reached for the session's renewal:
    /// no renewal is asked for until the backoff passes.
    pub async fn note_unavailable(&self, key: &SessionKey) -> Result<(), StoreError> {
        self.reach()?;
        let memory = match &self.backend {
            Backend::Memory(memory) => memory,
            Backend::Postgres(postgres) => {
                let client = self.connection(postgres).await?;
                return postgres::note_unavailable(&**client, &key.0)
                    .await
                    .map_err(|_| self.unavailable(Vec::new()));
            }
        };
        let now = self.now();
        let mut sessions = lock(&memory.sessions);
        if let Some(session) = sessions.entries.get_mut(key) {
            let failures = session.backoff.map_or(1, |backoff| backoff.failures + 1);
            let doublings = failures.saturating_sub(1).min(4);
            let delay = (FIRST_BACKOFF * 2u32.pow(doublings)).min(MAXIMUM_BACKOFF);
            session.backoff = Some(Backoff {
                failures,
                retry_after: now + delay,
            });
        }
        Ok(())
    }

    /// End the session and return it, so the caller can revoke its tokens.
    /// Its call passes end once the removal returned.
    pub async fn remove(&self, key: &SessionKey) -> Result<Option<Session>, StoreError> {
        self.reach()?;
        let removed = match &self.backend {
            Backend::Memory(memory) => lock(&memory.sessions).take(key),
            Backend::Postgres(postgres) => self.remove_postgres(postgres, key, false).await?,
        };
        if removed.is_some() {
            self.end_passes([key]);
        }
        Ok(removed)
    }

    /// How many sessions the store holds, expired or not.
    pub async fn session_count(&self) -> Result<usize, StoreError> {
        self.reach()?;
        match &self.backend {
            Backend::Memory(memory) => Ok(lock(&memory.sessions).entries.len()),
            Backend::Postgres(postgres) => {
                let client = self.connection(postgres).await?;
                postgres::session_count(&**client)
                    .await
                    .map_err(|_| self.unavailable(Vec::new()))
            }
        }
    }

    /// The sessions of the in-memory backend.
    #[cfg(test)]
    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        let Backend::Memory(memory) = &self.backend else {
            panic!("the sessions of the in-memory backend");
        };
        lock(&memory.sessions)
    }

    #[cfg(test)]
    pub(crate) fn review_index_membership(&self, key: &SessionKey, bearer: &str) -> (bool, bool) {
        let sessions = self.sessions();
        let index = sessions.review.as_ref().expect("review is configured");
        (
            index.by_session.contains_key(key),
            index
                .by_bearer
                .get(&digest(bearer))
                .is_some_and(|keys| keys.contains_key(key)),
        )
    }
}

/// The refresh tokens of `sessions` a call took out of the store, by sign-in
/// kind.
fn taken_tokens(sessions: &[postgres::SweptSession]) -> Vec<(String, Vec<RefreshToken>)> {
    sessions
        .iter()
        .map(|session| {
            (
                session.payload.kind.clone(),
                refresh_tokens_of(&session.payload.grants),
            )
        })
        .collect()
}

/// The PostgreSQL arm of each store call. A call that took rows holding
/// refresh tokens and then failed queues those tokens before it answers
/// [`StoreError`]: tokens in hand are never dropped.
impl Store {
    async fn connection(
        &self,
        postgres: &Postgres,
    ) -> Result<deadpool_postgres::Object, StoreError> {
        postgres
            .client()
            .await
            .map_err(|_| self.unavailable(Vec::new()))
    }

    /// The failure of a call that had already taken `sessions` out of the
    /// store: their refresh tokens are queued.
    fn taken_unavailable(&self, sessions: Vec<postgres::SweptSession>) -> StoreError {
        self.unavailable(taken_tokens(&sessions))
    }

    /// The sessions a call took out of the store, as the store's own type.
    /// One that does not convert back has its refresh tokens queued and its
    /// passes ended all the same.
    fn taken(&self, sessions: Vec<postgres::SweptSession>, read: &ReadTime) -> Vec<(Key, Session)> {
        sessions
            .into_iter()
            .filter_map(|taken| {
                let key = SessionKey(taken.key);
                let tokens = refresh_tokens_of(&taken.payload.grants);
                let kind = taken.payload.kind.clone();
                match session_of(taken.payload, read) {
                    Some(session) => Some((key, session)),
                    None => {
                        tracing::error!("the session store is unavailable");
                        self.revoke_later(&kind, tokens);
                        self.end_passes([&key]);
                        None
                    }
                }
            })
            .collect()
    }

    async fn begin_sign_in_postgres(
        &self,
        postgres: &Postgres,
        cookie: &str,
        pending: &PendingSignIn,
        lifetime: Duration,
    ) -> Result<Result<(), Exhausted>, StoreError> {
        let payload = pending_payload(pending, &postgres.read_time())
            .ok_or_else(|| self.unavailable(Vec::new()))?;
        let client = self.connection(postgres).await?;
        let maximum = u32::try_from(self.maximum_pending).unwrap_or(u32::MAX);
        match postgres::insert_pending_sign_in(
            &**client,
            postgres.keys(),
            &digest(cookie),
            &payload,
            lifetime,
            maximum,
        )
        .await
        {
            Ok(()) => Ok(Ok(())),
            Err(postgres::PendingInsertError::Full) => Ok(Err(Exhausted)),
            Err(postgres::PendingInsertError::Unavailable) => Err(self.unavailable(Vec::new())),
        }
    }

    /// Take the sign-in in progress behind `cookie`, live or expired, with
    /// whether it is live. A row that does not open is no sign-in.
    async fn take_sign_in_postgres(
        &self,
        postgres: &Postgres,
        cookie: &str,
    ) -> Result<Option<(PendingSignIn, bool)>, StoreError> {
        let mut client = self.connection(postgres).await?;
        let taken = postgres::take_pending_sign_in(&mut client, postgres.keys(), &digest(cookie))
            .await
            .map_err(|error| {
                self.unavailable(
                    error
                        .payload
                        .iter()
                        .map(|payload| (payload.kind.clone(), refresh_tokens_of(&payload.grants)))
                        .collect(),
                )
            })?;
        let (payload, live) = match taken {
            postgres::PendingTake::Live(payload) => (payload, true),
            postgres::PendingTake::Expired(payload) => (payload, false),
            postgres::PendingTake::Missing | postgres::PendingTake::Unreadable => return Ok(None),
        };
        let tokens = (payload.kind.clone(), refresh_tokens_of(&payload.grants));
        match pending_of(payload, &postgres.read_time()) {
            Some(pending) => Ok(Some((pending, live))),
            None => Err(self.unavailable(vec![tokens])),
        }
    }

    /// One sweep of each table, batch after batch until a batch comes back
    /// short. Returns how many sign-ins and sessions ended.
    ///
    /// Each batch waits on the database for [`postgres::STATEMENT_BOUND`] at
    /// most, the first one its wait for the connection included. A sweep that
    /// fails closes its connection, which may still be inside a statement,
    /// and the next sweep takes a fresh one.
    async fn sweep_postgres(&self, postgres: &Postgres) -> Result<(usize, usize), StoreError> {
        let first = tokio::time::Instant::now() + postgres::STATEMENT_BOUND;
        let mut client = tokio::time::timeout_at(first, self.connection(postgres))
            .await
            .map_err(|_| self.batch_failed(first, Vec::new()))??;
        let swept = self.sweep_batches(postgres, &mut client, first).await;
        if swept.is_err() {
            postgres::discard(client);
        }
        swept
    }

    async fn sweep_batches(
        &self,
        postgres: &Postgres,
        client: &mut deadpool_postgres::Object,
        first: tokio::time::Instant,
    ) -> Result<(usize, usize), StoreError> {
        let mut first = Some(first);
        let mut within = || {
            first
                .take()
                .unwrap_or_else(|| tokio::time::Instant::now() + postgres::STATEMENT_BOUND)
        };
        let keys = postgres.keys();
        let batch = SWEEP_BATCH as usize;
        let mut sign_ins = 0;
        loop {
            let deadline = within();
            let swept = postgres::sweep_pending_sign_ins(client, keys, SWEEP_BATCH, deadline)
                .await
                .map_err(|error| {
                    self.batch_failed(
                        deadline,
                        error
                            .payloads
                            .iter()
                            .map(|payload| {
                                (payload.kind.clone(), refresh_tokens_of(&payload.grants))
                            })
                            .collect(),
                    )
                })?;
            sign_ins += swept.payloads.len();
            for payload in &swept.payloads {
                self.revoke_later(&payload.kind, refresh_tokens_of(&payload.grants));
            }
            if swept.payloads.len() + swept.unreadable < batch {
                break;
            }
        }
        let mut sessions = 0;
        loop {
            let deadline = within();
            let swept = postgres::sweep_sessions(client, keys, self.idle(), SWEEP_BATCH, deadline)
                .await
                .map_err(|error| self.batch_failed(deadline, taken_tokens(&error.sessions)))?;
            let full = swept.sessions.len() + swept.unreadable >= batch;
            let ended = self.taken(swept.sessions, &postgres.read_time());
            sessions += ended.len();
            self.finish_expired(&ended);
            if !full {
                break;
            }
        }
        loop {
            let deadline = within();
            let deleted = postgres::sweep_review_bearers(client, SWEEP_BATCH, deadline)
                .await
                .map_err(|_| self.batch_failed(deadline, Vec::new()))?;
            if deleted < u64::from(SWEEP_BATCH) {
                break;
            }
        }
        Ok((sign_ins, sessions))
    }

    async fn ended_among_postgres(
        &self,
        postgres: &Postgres,
        keys: &[SessionKey],
    ) -> Result<Vec<SessionKey>, StoreError> {
        let client = self.connection(postgres).await?;
        let keys: Vec<[u8; 32]> = keys.iter().map(|key| key.0).collect();
        postgres::ended_among(&**client, &keys, self.idle())
            .await
            .map(|ended| ended.into_iter().map(SessionKey).collect())
            .map_err(|_| self.unavailable(Vec::new()))
    }

    async fn insert_postgres(
        &self,
        postgres: &Postgres,
        key: &SessionKey,
        session: &Session,
    ) -> Result<Result<Replaced, Exhausted>, StoreError> {
        let read = postgres.read_time();
        let Some(payload) = session_payload(session, &read) else {
            return Err(self.unavailable(Vec::new()));
        };
        let deadline = payload.deadline;
        let mut client = self.connection(postgres).await?;
        let maximum = u32::try_from(self.maximum_sessions).unwrap_or(u32::MAX);
        let inserted = postgres::insert_session(
            &mut client,
            postgres.keys(),
            postgres::NewSession {
                key: &key.0,
                payload: &payload,
                deadline,
            },
            self.idle(),
            maximum,
            self.review_audience.as_deref(),
        )
        .await
        .map_err(|error| self.taken_unavailable(error.replaced))?;
        match inserted {
            postgres::SessionInsert::Full => Ok(Err(Exhausted)),
            postgres::SessionInsert::Admitted { replaced, .. } => {
                let replaced = self.taken(replaced, &read);
                self.end_passes(replaced.iter().map(|(key, _)| key));
                Ok(Ok(Replaced(
                    replaced.into_iter().map(|(_, session)| session).collect(),
                )))
            }
        }
    }

    /// The live session behind `key`. One that the read found over is ended
    /// here, as in memory.
    async fn read_postgres(
        &self,
        postgres: &Postgres,
        key: &SessionKey,
        touch: bool,
    ) -> Result<Option<Box<postgres::ReadSession>>, StoreError> {
        let mut client = self.connection(postgres).await?;
        let read = postgres::read_session(&mut client, postgres.keys(), &key.0, self.idle(), touch)
            .await
            .map_err(|error| self.taken_unavailable(error.sessions))?;
        drop(client);
        if let Some(ended) = read.ended {
            let ended = self.taken(vec![ended], &postgres.read_time());
            self.finish_expired(&ended);
        }
        if let Some(session) = &read.session {
            postgres.note_read(session.read);
        }
        Ok(read.session)
    }

    async fn review_read_postgres(
        &self,
        postgres: &Postgres,
        bearer: &str,
    ) -> Result<ReviewMatch, StoreError> {
        let mut client = self.connection(postgres).await?;
        let read = postgres::review_read(
            &mut client,
            postgres.keys(),
            &digest(bearer),
            self.review_audience.as_deref(),
            self.idle(),
        )
        .await
        .map_err(|error| self.taken_unavailable(error.sessions))?;
        drop(client);
        let ended = self.taken(read.ended, &postgres.read_time());
        self.finish_expired(&ended);
        match read.found {
            postgres::ReviewFound::Missing => Ok(ReviewMatch::Missing),
            postgres::ReviewFound::Ambiguous => Ok(ReviewMatch::Ambiguous),
            postgres::ReviewFound::One(session) => {
                postgres.note_read(session.read);
                let view = self.view_of(&session)?;
                Ok(ReviewMatch::One(SessionKey(session.key), Box::new(view)))
            }
        }
    }

    /// Remove the session behind `key` and return it. With `expired`, one
    /// that was removed is finished as a session that ended without a
    /// sign-out, and nothing is returned.
    async fn remove_postgres(
        &self,
        postgres: &Postgres,
        key: &SessionKey,
        expired: bool,
    ) -> Result<Option<Session>, StoreError> {
        let mut client = self.connection(postgres).await?;
        let removed = postgres::remove_session(&mut client, postgres.keys(), &key.0)
            .await
            .map_err(|error| {
                self.unavailable(
                    error
                        .payload
                        .iter()
                        .map(|payload| (payload.kind.clone(), refresh_tokens_of(&payload.grants)))
                        .collect(),
                )
            })?;
        drop(client);
        let payload = match removed {
            postgres::SessionRemoval::Removed(payload) => *payload,
            postgres::SessionRemoval::Missing => return Ok(None),
            postgres::SessionRemoval::Unreadable => {
                self.end_passes([key]);
                return Ok(None);
            }
        };
        let mut taken = self.taken(
            vec![postgres::SweptSession {
                key: key.0,
                payload,
            }],
            &postgres.read_time(),
        );
        if expired {
            self.finish_expired(&taken);
            return Ok(None);
        }
        Ok(taken.pop().map(|(_, session)| session))
    }

    async fn apply_renewed_postgres(
        &self,
        postgres: &Postgres,
        key: &SessionKey,
        audience: &str,
        renewed: Renewed,
    ) -> Result<Result<(), Renewed>, StoreError> {
        let read = postgres.read_time();
        let Ok(expires_at) = read.absolute(renewed.expires_at) else {
            return Err(self.unavailable(Vec::new()));
        };
        let grant = postgres::RenewedGrant {
            access_token: bearer_text(&renewed.access_token),
            expires_at,
            refresh_token: renewed
                .refresh_token
                .as_ref()
                .map(|token| Zeroizing::new(token.expose().to_owned())),
        };
        let mut client = self.connection(postgres).await?;
        let applied = postgres::apply_renewed(
            &mut client,
            postgres.keys(),
            &key.0,
            self.idle(),
            audience,
            self.review_audience.as_deref(),
            grant,
        )
        .await;
        drop(client);
        match applied {
            Ok(postgres::ApplyRenewed::Stored) => Ok(Ok(())),
            Ok(postgres::ApplyRenewed::Rejected { ended, .. }) => {
                let ended = self.taken(ended.into_iter().map(|ended| *ended).collect(), &read);
                self.finish_expired(&ended);
                Ok(Err(renewed))
            }
            Err(error) => {
                Err(self.taken_unavailable(error.ended.into_iter().map(|ended| *ended).collect()))
            }
        }
    }

    /// The view of a session the database answered with.
    fn view_of(&self, session: &postgres::ReadSession) -> Result<View, StoreError> {
        let read = &session.read;
        let payload = &session.payload;
        let converted = || {
            let retry_after = session
                .renew_retry_at
                .map(|at| read.instant(at))
                .transpose()
                .ok()?;
            let grants = payload
                .grants
                .iter()
                .map(|grant| {
                    Some(ViewGrant {
                        audience: grant.audience.clone(),
                        access: Access {
                            token: BearerToken::new(grant.access_token.as_str()).ok()?,
                            expires_at: read.instant(grant.expires_at).ok()?,
                            issued_at: read.instant(grant.issued_at).ok()?,
                            retry_after,
                        },
                        refreshable: grant.refresh_token.is_some(),
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            Some(View {
                kind: payload.kind.clone(),
                external: payload.external,
                issuer: payload.issuer.clone(),
                subject: payload.subject.clone(),
                claims: payload.claims.clone(),
                acting_for: payload.acting_for.as_ref().map(|pair| ActingForContext {
                    register: pair.register.clone(),
                    party: pair.party.clone(),
                }),
                now: read.at(),
                grants,
            })
        };
        converted().ok_or_else(|| self.unavailable(Vec::new()))
    }

    /// What a renewal of `audience` reads from a session the database
    /// answered with.
    fn renewal_read_of(
        &self,
        session: &postgres::ReadSession,
        audience: &str,
    ) -> Result<Option<RenewalRead>, StoreError> {
        let Some(grant) = session
            .payload
            .grants
            .iter()
            .find(|grant| grant.audience == audience)
        else {
            return Ok(None);
        };
        let Some(refresh_token) = &grant.refresh_token else {
            return Ok(None);
        };
        let view = self.view_of(session)?;
        let (Some(access), Ok(refresh_token)) = (
            view.grants
                .into_iter()
                .find(|held| held.audience == audience)
                .map(|held| held.access),
            RefreshToken::new(refresh_token.as_str()),
        ) else {
            return Err(self.unavailable(Vec::new()));
        };
        Ok(Some(RenewalRead {
            now: view.now,
            access,
            refresh_token,
            subject: view.subject,
        }))
    }
}

/// The refresh tokens `grants` hold.
fn refresh_tokens_of(grants: &[GrantPayload]) -> Vec<RefreshToken> {
    grants
        .iter()
        .filter_map(|grant| grant.refresh_token.as_ref())
        .filter_map(|token| RefreshToken::new(token.as_str()).ok())
        .collect()
}

fn acting_for_payload(pair: &ActingForContext) -> ActingForPayload {
    ActingForPayload {
        register: pair.register.clone(),
        party: pair.party.clone(),
    }
}

fn acting_for_of(pair: ActingForPayload) -> ActingForContext {
    ActingForContext {
        register: pair.register,
        party: pair.party,
    }
}

/// `grant` with its times on the database's clock, by `read`.
fn grant_payload(grant: &AudienceGrant, read: &ReadTime) -> Option<GrantPayload> {
    Some(GrantPayload {
        audience: grant.audience.clone(),
        access_token: bearer_text(&grant.access_token),
        expires_at: read.absolute(grant.expires_at).ok()?,
        issued_at: read.absolute(grant.issued_at).ok()?,
        refresh_token: grant
            .refresh_token
            .as_ref()
            .map(|token| Zeroizing::new(token.expose().to_owned())),
    })
}

/// `grant` with its times as process instants, by `read`.
fn grant_of(grant: GrantPayload, read: &ReadTime) -> Option<AudienceGrant> {
    Some(AudienceGrant {
        audience: grant.audience,
        access_token: BearerToken::new(grant.access_token.as_str()).ok()?,
        expires_at: read.instant(grant.expires_at).ok()?,
        issued_at: read.instant(grant.issued_at).ok()?,
        refresh_token: grant
            .refresh_token
            .map(|token| RefreshToken::new(token.as_str()))
            .transpose()
            .ok()?,
    })
}

/// What the seal of `session`'s row holds. Its deadline is cut to the
/// microsecond, as the row's `deadline` column holds it, so the two agree.
fn session_payload(session: &Session, read: &ReadTime) -> Option<SessionPayload> {
    let deadline = read.absolute(session.deadline).ok()?;
    let deadline = deadline
        .replace_nanosecond(deadline.nanosecond() / 1_000 * 1_000)
        .ok()?;
    Some(SessionPayload {
        kind: session.kind.clone(),
        issuer: session.issuer.clone(),
        subject: session.subject.clone(),
        external: session.external,
        claims: session.claims.clone(),
        grants: session
            .audiences
            .iter()
            .map(|grant| grant_payload(grant, read))
            .collect::<Option<_>>()?,
        acting_for: session.acting_for.as_ref().map(acting_for_payload),
        deadline,
        earlier_review_bearers: Vec::new(),
    })
}

/// A session taken out of the database. Its deadline is no longer read, so
/// it is set to the read: it only ends.
fn session_of(payload: SessionPayload, read: &ReadTime) -> Option<Session> {
    let audiences = payload
        .grants
        .into_iter()
        .map(|grant| grant_of(grant, read))
        .collect::<Option<_>>()?;
    let mut session = Session::new(
        payload.kind,
        payload.issuer,
        payload.subject,
        payload.claims,
        audiences,
        read.at(),
    );
    session.external = payload.external;
    session.acting_for = payload.acting_for.map(acting_for_of);
    Some(session)
}

/// What the seal of `pending`'s row holds.
fn pending_payload(pending: &PendingSignIn, read: &ReadTime) -> Option<PendingSignInPayload> {
    Some(PendingSignInPayload {
        kind: pending.kind.clone(),
        return_to: pending.return_to.clone(),
        audiences: pending.audiences.clone(),
        hop: pending.hop,
        state: pending.state.clone(),
        nonce: pending.nonce.clone(),
        verifier: pending.verifier.clone(),
        person: pending.person.as_ref().map(|person| PersonPayload {
            subject: person.subject.clone(),
            claims: person.claims.clone(),
        }),
        grants: pending
            .grants
            .iter()
            .map(|grant| grant_payload(grant, read))
            .collect::<Option<_>>()?,
    })
}

/// A sign-in in progress taken out of the database.
fn pending_of(payload: PendingSignInPayload, read: &ReadTime) -> Option<PendingSignIn> {
    Some(PendingSignIn {
        kind: payload.kind,
        return_to: payload.return_to,
        audiences: payload.audiences,
        hop: payload.hop,
        state: payload.state,
        nonce: payload.nonce,
        verifier: payload.verifier,
        person: payload.person.map(|person| Person {
            subject: person.subject,
            claims: person.claims,
        }),
        grants: payload
            .grants
            .into_iter()
            .map(|grant| grant_of(grant, read))
            .collect::<Option<_>>()?,
        expires_at: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn store(maximum_sessions: usize, maximum_pending: usize) -> (Arc<ManualClock>, Store) {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), maximum_sessions, maximum_pending);
        (clock, store)
    }

    fn pending() -> PendingSignIn {
        PendingSignIn::new(
            "citizen".to_owned(),
            "/apply/".to_owned(),
            vec!["urn:person".to_owned(), "urn:other".to_owned()],
            "state".to_owned(),
            "nonce".to_owned(),
            "verifier".to_owned(),
        )
    }

    fn grant(
        audience: &str,
        access: &str,
        expires_at: Instant,
        refresh: Option<&str>,
    ) -> AudienceGrant {
        AudienceGrant {
            audience: audience.to_owned(),
            access_token: BearerToken::new(access).expect("token"),
            expires_at,
            issued_at: Instant::now(),
            refresh_token: refresh.map(|token| RefreshToken::new(token).expect("token")),
        }
    }

    fn session_for(clock: &ManualClock, issuer: &str, subject: &str) -> Session {
        let now = clock.now();
        let mut claims = Map::new();
        claims.insert("sub".to_owned(), Value::from(subject));
        Session::new(
            "citizen".to_owned(),
            issuer.to_owned(),
            subject.to_owned(),
            claims,
            vec![
                grant(
                    "urn:person",
                    "access-person",
                    now + Duration::from_secs(300),
                    Some("refresh-person"),
                ),
                grant(
                    "urn:other",
                    "access-other",
                    now + Duration::from_secs(300),
                    None,
                ),
            ],
            now + Duration::from_secs(3600),
        )
    }

    #[test]
    fn tokens_are_256_bit_base64url() {
        let token = random_token().expect("random");
        assert!(well_formed_token(&token));
        assert_ne!(token, random_token().expect("random"));
        assert!(!well_formed_token(&format!("{}=", &token[..42])));
        assert!(!well_formed_token(&token[..42]));
        assert!(!well_formed_token(&format!("{token}A")));
    }

    #[test]
    fn tokens_match_only_when_every_byte_agrees() {
        let token = random_token().expect("random");
        assert!(tokens_match(&token, &token.clone()));
        let mut other = token.clone().into_bytes();
        other[42] = if other[42] == b'A' { b'B' } else { b'A' };
        let other = String::from_utf8(other).expect("ascii");
        assert!(!tokens_match(&token, &other));
        assert!(!tokens_match(&token, &token[..42]));
        assert!(!tokens_match(&token[..42], &token));
        assert!(!tokens_match("", &token));
    }

    #[test]
    fn a_pending_sign_in_advances_hop_by_hop_with_fresh_secrets() {
        let mut pending = pending();
        assert_eq!(pending.audience(), Some("urn:person"));
        assert!(!pending.is_last_hop());
        let now = Instant::now();
        pending.advance(
            grant("urn:person", "access-person", now, Some("refresh-person")),
            "state-two".to_owned(),
            "nonce-two".to_owned(),
            "verifier-two".to_owned(),
        );
        assert_eq!(pending.hop, 1);
        assert_eq!(pending.audience(), Some("urn:other"));
        assert!(pending.is_last_hop());
        assert_eq!(pending.grants.len(), 1);
        assert_eq!(pending.state.as_str(), "state-two");
        assert_eq!(pending.nonce.as_str(), "nonce-two");
        assert_eq!(pending.verifier.as_str(), "verifier-two");
        assert!(!format!("{pending:?}").contains("state-two"));
    }

    /// Admit `session` under `cookie`, which the store must have room for.
    async fn admit(store: &Store, cookie: &str, session: Session) {
        let _ = store
            .insert(&SessionKey::of_cookie(cookie), session)
            .await
            .expect("store")
            .expect("room");
    }

    /// The session behind `cookie`, read with `touch`.
    async fn read(store: &Store, cookie: &str, touch: bool) -> Option<View> {
        store
            .read(&SessionKey::of_cookie(cookie), touch)
            .await
            .expect("store")
    }

    #[tokio::test]
    async fn a_pending_sign_in_is_single_use_and_bounded() {
        let (_clock, store) = store(1, 1);
        let lifetime = Duration::from_secs(60);
        store
            .begin_sign_in("a", pending(), lifetime)
            .await
            .expect("store")
            .expect("room");
        assert_eq!(
            store.begin_sign_in("b", pending(), lifetime).await,
            Ok(Err(Exhausted))
        );
        let finished = store
            .finish_sign_in("a")
            .await
            .expect("store")
            .expect("pending");
        assert_eq!(finished.kind, "citizen");
        assert_eq!(finished.return_to, "/apply/");
        assert!(store.finish_sign_in("a").await.expect("store").is_none());
        store
            .begin_sign_in("b", pending(), lifetime)
            .await
            .expect("store")
            .expect("room again");
    }

    #[tokio::test]
    async fn an_expired_pending_sign_in_is_refused_and_evicted_to_make_room() {
        let (clock, store) = store(1, 1);
        store
            .begin_sign_in("a", pending(), Duration::from_secs(60))
            .await
            .expect("store")
            .expect("room");
        clock.advance(Duration::from_secs(61));
        store
            .begin_sign_in("b", pending(), Duration::from_secs(60))
            .await
            .expect("store")
            .expect("the expired entry made room");
        assert!(store.finish_sign_in("a").await.expect("store").is_none());
        let (clock, store) = self::store(1, 1);
        store
            .begin_sign_in("a", pending(), Duration::from_secs(60))
            .await
            .expect("store")
            .expect("room");
        clock.advance(Duration::from_secs(61));
        assert!(store.finish_sign_in("a").await.expect("store").is_none());
    }

    #[tokio::test]
    async fn a_session_is_live_until_its_absolute_deadline() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        let live = read(&store, "a", true).await.expect("live");
        assert_eq!(live.kind, "citizen");
        assert!(read(&store, "unknown", true).await.is_none());
        clock.advance(Duration::from_secs(3599));
        assert!(read(&store, "a", true).await.is_some());
        clock.advance(Duration::from_secs(1));
        assert!(read(&store, "a", true).await.is_none());
        assert_eq!(
            store.session_count().await,
            Ok(0),
            "an expired session is removed"
        );
    }

    #[tokio::test]
    async fn the_renewal_lock_is_one_per_session() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        admit(&store, "b", session_for(&clock, "https://id.example", "p2")).await;
        let (a, b) = (SessionKey::of_cookie("a"), SessionKey::of_cookie("b"));
        let held = store
            .try_lock_renewal(&a)
            .await
            .expect("store")
            .expect("free");
        assert!(
            store.try_lock_renewal(&a).await.expect("store").is_none(),
            "one renewal at a time"
        );
        assert!(
            store.try_lock_renewal(&b).await.expect("store").is_some(),
            "each session has its own"
        );
        let until = tokio::time::Instant::now() + Duration::from_millis(10);
        assert!(
            store
                .lock_renewal(&a, until)
                .await
                .expect("store")
                .is_none(),
            "a waiter gives up at its deadline"
        );
        drop(held);
        let until = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(store
            .lock_renewal(&a, until)
            .await
            .expect("store")
            .is_some());
        assert!(store.remove(&a).await.expect("store").is_some());
        assert!(
            store.try_lock_renewal(&a).await.expect("store").is_none(),
            "a session that is gone"
        );
    }

    /// The refresh token a renewal of `audience` would read.
    async fn refresh_token(store: &Store, cookie: &str, audience: &str) -> Option<RefreshToken> {
        store
            .renewal_read(&SessionKey::of_cookie(cookie), audience)
            .await
            .expect("store")
            .map(|read| read.refresh_token)
    }

    #[tokio::test]
    async fn a_session_holds_tokens_per_audience() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        let access = read(&store, "a", false)
            .await
            .and_then(|view| view.access("urn:person"))
            .expect("person token");
        assert_eq!(
            access.token.authorization_header_value(),
            "Bearer access-person"
        );
        assert_eq!(access.expires_at, clock.now() + Duration::from_secs(300));
        assert!(read(&store, "a", false)
            .await
            .and_then(|view| view.access("urn:missing"))
            .is_none());
        assert!(read(&store, "unknown", false)
            .await
            .and_then(|view| view.access("urn:person"))
            .is_none());
        assert_eq!(
            refresh_token(&store, "a", "urn:person")
                .await
                .expect("refresh")
                .expose(),
            "refresh-person"
        );
        assert!(refresh_token(&store, "a", "urn:other").await.is_none());
    }

    #[tokio::test]
    async fn a_renewal_replaces_the_token_and_the_rotated_refresh_token() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        let later = clock.now() + Duration::from_secs(900);
        let renewed = |refresh: Option<&str>| Renewed {
            access_token: BearerToken::new("access-new").expect("token"),
            expires_at: later,
            refresh_token: refresh.map(|token| RefreshToken::new(token).expect("token")),
        };
        assert!(store
            .apply_renewed(
                &SessionKey::of_cookie("a"),
                "urn:person",
                renewed(Some("refresh-new"))
            )
            .await
            .expect("store")
            .is_ok());
        let access = read(&store, "a", false)
            .await
            .and_then(|view| view.access("urn:person"))
            .expect("token");
        assert_eq!(
            access.token.authorization_header_value(),
            "Bearer access-new"
        );
        assert_eq!(access.expires_at, later);
        assert_eq!(
            refresh_token(&store, "a", "urn:person")
                .await
                .expect("refresh")
                .expose(),
            "refresh-new"
        );
        // An issuer that does not rotate leaves the held refresh token alone.
        assert!(store
            .apply_renewed(&SessionKey::of_cookie("a"), "urn:person", renewed(None))
            .await
            .expect("store")
            .is_ok());
        assert_eq!(
            refresh_token(&store, "a", "urn:person")
                .await
                .expect("refresh")
                .expose(),
            "refresh-new"
        );
        assert!(store
            .apply_renewed(&SessionKey::of_cookie("a"), "urn:missing", renewed(None))
            .await
            .expect("store")
            .is_err());
        // A renewal for a session that is gone comes back with its rotated
        // refresh token.
        let handed_back = store
            .apply_renewed(
                &SessionKey::of_cookie("unknown"),
                "urn:person",
                renewed(Some("refresh-rotated")),
            )
            .await
            .expect("store")
            .expect_err("the session is gone");
        assert_eq!(
            handed_back.refresh_token.expect("rotated").expose(),
            "refresh-rotated"
        );
    }

    #[tokio::test]
    async fn claims_are_the_allow_listed_values_the_session_was_made_with() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        let claims = read(&store, "a", false)
            .await
            .map(|view| view.claims)
            .expect("claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims["sub"], "p1");
        assert!(read(&store, "unknown", false)
            .await
            .map(|view| view.claims)
            .is_none());
    }

    #[tokio::test]
    async fn removing_a_session_returns_it_with_its_refresh_tokens() {
        let (clock, store) = store(4, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        let removed = store
            .remove(&SessionKey::of_cookie("a"))
            .await
            .expect("store")
            .expect("session");
        let tokens = removed.refresh_tokens();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].expose(), "refresh-person");
        assert!(read(&store, "a", true).await.is_none());
        assert!(store
            .remove(&SessionKey::of_cookie("a"))
            .await
            .expect("store")
            .is_none());
    }

    /// Admit `session` under `cookie`: the sessions it replaced, or the
    /// store's refusal.
    async fn insert(store: &Store, cookie: &str, session: Session) -> Result<Replaced, Exhausted> {
        store
            .insert(&SessionKey::of_cookie(cookie), session)
            .await
            .expect("store")
    }

    #[tokio::test]
    async fn a_person_signing_in_again_replaces_their_oldest_session() {
        let (clock, store) = store(MAXIMUM_SESSIONS_PER_PERSON + 1, 1);
        let cookies: Vec<String> = (0..3 * MAXIMUM_SESSIONS_PER_PERSON)
            .map(|index| format!("a{index}"))
            .collect();
        for cookie in &cookies {
            let replaced = insert(
                &store,
                cookie,
                session_for(&clock, "https://id.example", "a"),
            )
            .await
            .expect("the person's own share");
            assert!(replaced.len() <= 1);
        }
        let (replaced, held) = cookies.split_at(cookies.len() - MAXIMUM_SESSIONS_PER_PERSON);
        for cookie in replaced {
            assert!(read(&store, cookie, true).await.is_none());
        }
        for cookie in held {
            assert!(read(&store, cookie, true).await.is_some());
        }
        let replaced = insert(&store, "b", session_for(&clock, "https://id.example", "b"))
            .await
            .expect("room for another person");
        assert!(replaced.is_empty());
        assert_eq!(
            insert(&store, "c", session_for(&clock, "https://id.example", "c"))
                .await
                .unwrap_err(),
            Exhausted
        );
        let replaced = insert(
            &store,
            "a-again",
            session_for(&clock, "https://id.example", "a"),
        )
        .await
        .expect("a full store still replaces");
        assert_eq!(replaced.len(), 1);
        assert!(read(&store, &held[0], true).await.is_none());
        assert!(read(&store, "b", true).await.is_some());
    }

    #[tokio::test]
    async fn the_same_subject_at_another_issuer_is_another_person() {
        let (clock, store) = store(MAXIMUM_SESSIONS_PER_PERSON * 2, 1);
        for index in 0..MAXIMUM_SESSIONS_PER_PERSON {
            admit(
                &store,
                &format!("x{index}"),
                session_for(&clock, "https://one.example", "a"),
            )
            .await;
        }
        let replaced = insert(&store, "y", session_for(&clock, "https://two.example", "a"))
            .await
            .expect("room");
        assert!(replaced.is_empty());
        assert!(read(&store, "x0", true).await.is_some());
    }

    #[tokio::test]
    async fn a_session_an_insert_ended_stays_ended_and_is_handed_over_for_revocation() {
        let (clock, store) = store(8, 1);
        for index in 0..MAXIMUM_SESSIONS_PER_PERSON {
            admit(
                &store,
                &format!("a{index}"),
                session_for(&clock, "https://id.example", "a"),
            )
            .await;
        }
        let replaced = insert(
            &store,
            "new",
            session_for(&clock, "https://id.example", "a"),
        )
        .await
        .expect("replaces the oldest");
        assert!(read(&store, "a0", true).await.is_none());
        assert_eq!(replaced.sessions().count(), 1);
        assert!(replaced
            .sessions()
            .all(|session| !session.refresh_tokens().is_empty()));
        store
            .remove(&SessionKey::of_cookie("new"))
            .await
            .expect("store")
            .expect("the new session");
        assert!(read(&store, "a0", true).await.is_none());
    }

    #[tokio::test]
    async fn an_expired_session_makes_room_and_is_not_counted_against_the_share() {
        let (clock, store) = store(1, 1);
        admit(
            &store,
            "old",
            session_for(&clock, "https://id.example", "a"),
        )
        .await;
        clock.advance(Duration::from_secs(3601));
        let _ = insert(
            &store,
            "new",
            session_for(&clock, "https://id.example", "b"),
        )
        .await
        .expect("the expired session made room");
        assert!(read(&store, "new", true).await.is_some());
        assert!(read(&store, "old", true).await.is_none());
    }

    #[tokio::test]
    async fn a_refused_insert_changes_nothing() {
        let (clock, store) = store(1, 1);
        admit(&store, "a", session_for(&clock, "https://id.example", "a")).await;
        assert!(
            insert(&store, "b", session_for(&clock, "https://id.example", "b"))
                .await
                .is_err()
        );
        assert_eq!(store.session_count().await, Ok(1));
        assert!(read(&store, "a", true).await.is_some());
    }

    #[test]
    fn debug_output_never_carries_a_token_or_a_subject() {
        let (clock, store) = store(4, 1);
        let mut session = session_for(&clock, "https://id.example", "subject-canary");
        session.audiences[0].access_token = BearerToken::new("access-canary").expect("token");
        session.audiences[0].refresh_token =
            Some(RefreshToken::new("refresh-canary").expect("token"));
        let printed = format!("{session:?} {:?}", session.audiences[0]);
        assert!(!printed.contains("canary"), "{printed}");
        let printed = format!(
            "{:?}",
            PendingSignIn::new(
                "citizen".to_owned(),
                "/x/".to_owned(),
                vec!["urn:x".to_owned()],
                "state-canary".to_owned(),
                "nonce-canary".to_owned(),
                "verifier-canary".to_owned()
            )
        );
        assert!(!printed.contains("canary"), "{printed}");
        let _ = store;
    }

    #[test]
    fn a_session_key_is_the_cookie_digest_and_prints_nothing_of_it() {
        let cookie = random_token().expect("random");
        let key = SessionKey::of_cookie(&cookie);
        assert_eq!(key, SessionKey::of_cookie(&cookie));
        assert_ne!(key, SessionKey::of_cookie(&random_token().expect("random")));
        assert_eq!(key.0, <[u8; 32]>::from(Sha256::digest(cookie.as_bytes())));
        assert_eq!(format!("{key:?}"), "SessionKey(..)");
    }

    #[tokio::test]
    async fn a_session_unused_for_the_idle_lifetime_ends_and_use_extends_it() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 4, 1).with_idle_lifetime(Duration::from_secs(600));
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        clock.advance(Duration::from_secs(599));
        assert!(read(&store, "a", true).await.is_some());
        clock.advance(Duration::from_secs(599));
        assert!(
            read(&store, "a", true).await.is_some(),
            "the check at 599 s counted as use"
        );
        clock.advance(Duration::from_secs(600));
        assert!(read(&store, "a", true).await.is_none());
        assert_eq!(store.session_count().await, Ok(0));
    }

    #[tokio::test]
    async fn a_full_store_evicts_idle_sessions_first_and_then_refuses() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 2, 1).with_idle_lifetime(Duration::from_secs(600));
        admit(&store, "a", session_for(&clock, "https://id.example", "p1")).await;
        admit(&store, "b", session_for(&clock, "https://id.example", "p2")).await;
        assert_eq!(
            insert(&store, "c", session_for(&clock, "https://id.example", "p3"))
                .await
                .unwrap_err(),
            Exhausted
        );
        clock.advance(Duration::from_secs(300));
        assert!(read(&store, "a", true).await.is_some());
        clock.advance(Duration::from_secs(400));
        // "b" was last used 700 s ago, "a" 400 s ago.
        let _ = insert(&store, "c", session_for(&clock, "https://id.example", "p3"))
            .await
            .expect("the idle session made room");
        assert!(read(&store, "b", true).await.is_none());
        assert!(read(&store, "a", true).await.is_some());
        assert!(read(&store, "c", true).await.is_some());
        assert_eq!(
            insert(&store, "d", session_for(&clock, "https://id.example", "p4"))
                .await
                .unwrap_err(),
            Exhausted,
            "nothing else is idle"
        );
    }

    #[tokio::test]
    async fn expiry_paths_remove_both_review_index_entries() {
        for operation in ["reap", "cookie", "unrefreshable", "renewed", "sweep"] {
            let clock = Arc::new(ManualClock::new());
            let store = Store::new(clock.clone(), 1, 1).with_review_audience(Some("urn:person"));
            let mut session = session_for(&clock, "https://id.example", "person");
            if operation == "unrefreshable" {
                session.audiences[1].expires_at = clock.now() + Duration::from_secs(10);
            } else {
                session.deadline = clock.now() + Duration::from_secs(10);
            }
            let key = SessionKey::of_cookie("session");
            admit(&store, "session", session).await;
            assert_eq!(
                store.review_index_membership(&key, "access-person"),
                (true, true)
            );
            clock.advance(Duration::from_secs(11));
            match operation {
                "reap" => assert_eq!(store.reap().await.1, 1),
                "cookie" => assert!(read(&store, "session", true).await.is_none()),
                "unrefreshable" => {
                    let view = read(&store, "session", false).await.expect("live");
                    assert!(matches!(view.grant("urn:other"), Grant::Over));
                    store.end_expired(&key).await.expect("store");
                }
                "renewed" => assert!(store
                    .apply_renewed(
                        &key,
                        "urn:person",
                        Renewed {
                            access_token: BearerToken::new("replacement").expect("token"),
                            expires_at: clock.now() + Duration::from_secs(60),
                            refresh_token: None,
                        }
                    )
                    .await
                    .expect("store")
                    .is_err()),
                "sweep" => {
                    let _ = insert(
                        &store,
                        "other-session",
                        session_for(&clock, "https://id.example", "other-person"),
                    )
                    .await
                    .expect("swept session made room");
                }
                _ => unreachable!(),
            }
            assert_eq!(
                store.review_index_membership(&key, "access-person"),
                (false, false),
                "{operation}"
            );
        }
    }

    #[tokio::test]
    async fn the_person_index_follows_every_way_a_session_leaves() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 10, 1).with_idle_lifetime(Duration::from_secs(600));
        let indexed = |store: &Store| store.sessions().by_person.len();
        for (cookie, person) in [("a", "p1"), ("b", "p1"), ("c", "p2")] {
            admit(
                &store,
                cookie,
                session_for(&clock, "https://id.example", person),
            )
            .await;
        }
        assert_eq!(indexed(&store), 2);
        assert!(store
            .remove(&SessionKey::of_cookie("c"))
            .await
            .expect("store")
            .is_some());
        assert_eq!(indexed(&store), 1);
        // The person's sessions replaced by their share leave the index too.
        for cookie in ["d", "e"] {
            admit(
                &store,
                cookie,
                session_for(&clock, "https://id.example", "p1"),
            )
            .await;
        }
        assert_eq!(
            store.sessions().by_person.values().next().map(Vec::len),
            Some(3)
        );
        assert_eq!(store.session_count().await, Ok(3));
        clock.advance(Duration::from_secs(600));
        assert!(read(&store, "d", true).await.is_none());
        let _ = read(&store, "e", true).await;
        let _ = read(&store, "a", true).await;
        let _ = read(&store, "b", true).await;
        assert_eq!(store.session_count().await, Ok(0));
        assert_eq!(indexed(&store), 0);
    }

    #[tokio::test]
    async fn sessions_that_end_by_eviction_have_their_refresh_tokens_queued() {
        let clock = Arc::new(ManualClock::new());
        let issuer = crate::grants::fake::FakeIssuer::new(clock.clone());
        let (ended, revoker) = crate::revoker::channel(4);
        tokio::spawn(revoker.run(issuer.clone()));
        let store = Store::new(clock.clone(), 1, 1)
            .with_idle_lifetime(Duration::from_secs(600))
            .with_ended_sessions(ended.clone());
        let (access_token, expires_at, refresh) = issuer.sign_in("urn:person");
        let mut first = session_for(&clock, "https://id.example", "p1");
        first.audiences = vec![AudienceGrant {
            audience: "urn:person".to_owned(),
            access_token,
            expires_at,
            issued_at: clock.now(),
            refresh_token: Some(refresh.clone()),
        }];
        admit(&store, "a", first).await;
        clock.advance(Duration::from_secs(600));
        let _ = insert(&store, "b", session_for(&clock, "https://id.example", "p2"))
            .await
            .expect("the idle session made room");
        tokio::time::timeout(Duration::from_secs(60), async {
            while !issuer.family_revoked(&refresh) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the evicted session's family was revoked");
        assert_eq!(ended.failed(), 0);
        assert_eq!(ended.dropped(), 0);
    }

    /// A store whose ended sign-ins reach a fake issuer, and a pending
    /// sign-in holding the refresh token of a finished hop.
    fn with_issuer() -> (
        Arc<ManualClock>,
        Arc<crate::grants::fake::FakeIssuer>,
        Store,
        impl Fn() -> (PendingSignIn, RefreshToken),
    ) {
        let clock = Arc::new(ManualClock::new());
        let issuer = crate::grants::fake::FakeIssuer::new(clock.clone());
        let (ended, revoker) = crate::revoker::channel(8);
        tokio::spawn(revoker.run(issuer.clone()));
        let store = Store::new(clock.clone(), 4, 1).with_ended_sessions(ended);
        let make = {
            let (issuer, clock) = (issuer.clone(), clock.clone());
            move || {
                let (access_token, expires_at, refresh) = issuer.sign_in("urn:person");
                let mut pending = pending();
                pending.grants.push(AudienceGrant {
                    audience: "urn:person".to_owned(),
                    access_token,
                    expires_at,
                    issued_at: clock.now(),
                    refresh_token: Some(refresh.clone()),
                });
                (pending, refresh)
            }
        };
        (clock, issuer, store, make)
    }

    /// Hold `pending` under `cookie` for a minute, which the store must have
    /// room for.
    async fn begin(store: &Store, cookie: &str, pending: PendingSignIn) {
        store
            .begin_sign_in(cookie, pending, Duration::from_secs(60))
            .await
            .expect("store")
            .expect("room");
    }

    async fn until_revoked(issuer: &crate::grants::fake::FakeIssuer, token: &RefreshToken) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !issuer.family_revoked(token) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the family was revoked");
    }

    #[tokio::test]
    async fn the_hops_tokens_of_an_expired_pending_sign_in_are_revoked_when_it_returns() {
        let (clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        begin(&store, "a", held).await;
        clock.advance(Duration::from_secs(61));
        assert!(store.finish_sign_in("a").await.expect("store").is_none());
        until_revoked(&issuer, &refresh).await;
    }

    #[tokio::test]
    async fn the_hops_tokens_of_a_pending_sign_in_evicted_for_room_are_revoked() {
        let (clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        begin(&store, "a", held).await;
        clock.advance(Duration::from_secs(61));
        let (newcomer, newcomer_refresh) = make();
        begin(&store, "b", newcomer).await;
        until_revoked(&issuer, &refresh).await;
        assert!(!issuer.family_revoked(&newcomer_refresh));
    }

    #[tokio::test]
    async fn a_reap_revokes_expired_sign_ins_and_sessions_and_spares_live_ones() {
        let (clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        begin(&store, "a", held).await;
        let (access_token, expires_at, session_refresh) = issuer.sign_in("urn:person");
        let mut session = session_for(&clock, "https://id.example", "p1");
        session.audiences = vec![AudienceGrant {
            audience: "urn:person".to_owned(),
            access_token,
            expires_at,
            issued_at: clock.now(),
            refresh_token: Some(session_refresh.clone()),
        }];
        admit(&store, "s", session).await;
        assert_eq!(store.reap().await, (0, 0));
        clock.advance(Duration::from_secs(61));
        assert_eq!(store.reap().await, (1, 0), "the session is not over");
        until_revoked(&issuer, &refresh).await;
        assert!(!issuer.family_revoked(&session_refresh));
        clock.advance(Duration::from_secs(3600));
        assert_eq!(store.reap().await, (0, 1));
        until_revoked(&issuer, &session_refresh).await;
        assert_eq!(store.session_count().await, Ok(0));
        assert_eq!(store.sessions().by_person.len(), 0);
    }

    #[tokio::test]
    async fn abandoning_a_live_sign_in_revokes_its_tokens() {
        let (_clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        begin(&store, "a", held).await;
        store.abandon_sign_in("a").await.expect("store");
        until_revoked(&issuer, &refresh).await;
        assert!(store.finish_sign_in("a").await.expect("store").is_none());
    }

    #[test]
    fn a_store_without_a_queue_reports_that_nothing_was_queued() {
        let (_clock, store) = store(1, 1);
        assert!(!store.revoke_later("citizen", vec![RefreshToken::new("r").expect("token")]));
        assert!(store.revoke_later("citizen", Vec::new()));
    }

    fn acting_for(register: &str, party: &str) -> ActingForContext {
        ActingForContext {
            register: register.to_owned(),
            party: party.to_owned(),
        }
    }

    async fn insert_session(store: &Store, clock: &ManualClock, cookie: &str) -> SessionKey {
        admit(
            store,
            cookie,
            session_for(clock, "https://id.example", cookie),
        )
        .await;
        SessionKey::of_cookie(cookie)
    }

    /// Store `choice` over `expected` on the session behind `key`.
    async fn choose(
        store: &Store,
        key: &SessionKey,
        expected: Option<&ActingForContext>,
        choice: &ActingForContext,
    ) -> ChoiceStored {
        store
            .set_acting_for(key, expected, choice.clone())
            .await
            .expect("store")
    }

    #[tokio::test]
    async fn acting_for_choice_starts_none_switches_isolated_snapshots_and_clears() {
        let (clock, store) = store(4, 1);
        let key_a = insert_session(&store, &clock, "session-a").await;
        let key_b = insert_session(&store, &clock, "session-b").await;
        let check = |key: SessionKey, want: Option<ActingForContext>, label: &'static str| {
            let store = &store;
            async move {
                let live = store.read(&key, true).await.expect("store").expect(label);
                let still = store.read(&key, false).await.expect("store").expect(label);
                assert!(live.acting_for == want, "{label} live");
                assert!(still.acting_for == want, "{label} read");
                live
            }
        };
        let first = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        let second = acting_for("urn:register:beta", "22222222-2222-4222-8222-222222222222");
        let _ = check(key_a, None, "initial").await;
        assert_eq!(
            choose(&store, &key_a, None, &first).await,
            ChoiceStored::Stored,
            "first"
        );
        let snap = check(key_a, Some(first.clone()), "first").await;
        let _ = check(key_b, None, "other after first").await;
        assert_eq!(
            choose(&store, &key_a, Some(&first), &second).await,
            ChoiceStored::Stored,
            "switch"
        );
        assert!(snap.acting_for.as_ref() == Some(&first), "snapshot intact");
        let _ = check(key_a, Some(second.clone()), "switched").await;
        let _ = check(key_b, None, "other after switch").await;
        assert_eq!(
            store.clear_acting_for(&key_a).await,
            Ok(Some(Some(second))),
            "clear"
        );
        let _ = check(key_a, None, "cleared").await;
    }

    #[tokio::test]
    async fn a_choice_is_stored_only_over_the_choice_the_change_read() {
        let (clock, store) = store(4, 1);
        let key = insert_session(&store, &clock, "session").await;
        let first = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        let second = acting_for("urn:register:beta", "22222222-2222-4222-8222-222222222222");
        assert_eq!(
            choose(&store, &key, None, &first).await,
            ChoiceStored::Stored
        );
        // A change that read no choice lost to the one that stored `first`.
        assert_eq!(
            choose(&store, &key, None, &second).await,
            ChoiceStored::Changed
        );
        let view = read(&store, "session", false).await.expect("live");
        assert_eq!(view.acting_for.as_ref(), Some(&first), "kept as it was");
        // Storing the choice already stored changes nothing.
        assert_eq!(
            choose(&store, &key, Some(&first), &first).await,
            ChoiceStored::Stored
        );
    }

    #[tokio::test]
    async fn acting_for_updates_refuse_gone_removed_idle_and_expired_sessions() {
        let choice = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        for (label, idle, remove, advance) in [
            ("absent", None, false, 0),
            ("removed", None, true, 0),
            ("deadline", None, false, 3600),
            ("idle", Some(600), false, 600),
        ] {
            let (clock, base) = store(4, 1);
            let store = match idle {
                Some(seconds) => base.with_idle_lifetime(Duration::from_secs(seconds)),
                None => base,
            };
            let key = if label == "absent" {
                SessionKey::of_cookie(label)
            } else {
                insert_session(&store, &clock, label).await
            };
            if remove {
                assert_eq!(
                    choose(&store, &key, None, &choice).await,
                    ChoiceStored::Stored,
                    "set"
                );
                assert!(store.remove(&key).await.expect("store").is_some(), "remove");
            }
            if advance > 0 {
                clock.advance(Duration::from_secs(advance));
            }
            assert_eq!(
                choose(&store, &key, None, &choice).await,
                ChoiceStored::Gone,
                "{label}"
            );
            assert_eq!(
                store.clear_acting_for(&key).await,
                Ok(None),
                "{label} clear"
            );
            assert!(read(&store, label, false).await.is_none(), "{label} read");
            assert!(read(&store, label, true).await.is_none(), "{label} live");
            assert_eq!(
                store.session_count().await,
                Ok(0),
                "{label} not resurrected"
            );
        }
    }

    #[tokio::test]
    async fn acting_for_debug_omits_raw_party_and_register() {
        let (clock, store) = store(4, 1);
        let key = insert_session(&store, &clock, "debug").await;
        let register = "urn:register:debug-canary";
        let party = "33333333-3333-4333-8333-333333333333";
        assert_eq!(
            choose(&store, &key, None, &acting_for(register, party)).await,
            ChoiceStored::Stored
        );
        let live = read(&store, "debug", true).await.expect("live");
        let session = store.remove(&key).await.expect("store").expect("session");
        let (live_dbg, session_dbg) = (format!("{live:?}"), format!("{session:?}"));
        for (kind, text) in [("View", live_dbg), ("Session", session_dbg)] {
            for (field, raw) in [("party", party), ("register", register)] {
                assert!(!text.contains(raw), "{kind} debug leaked raw {field}");
            }
        }
    }

    /// Whether the choice lock of `key` is held elsewhere.
    async fn choice_held(store: &Store, key: &SessionKey) -> bool {
        tokio::time::timeout(Duration::from_millis(10), store.lock_choice(key))
            .await
            .is_err()
    }

    #[tokio::test]
    async fn acting_for_choice_lock_is_per_session_and_independent_from_renewal() {
        let (clock, store) = store(4, 1);
        let key_a = insert_session(&store, &clock, "choice-a").await;
        let key_b = insert_session(&store, &clock, "choice-b").await;

        let choice_guard = store.lock_choice(&key_a).await;
        assert!(choice_held(&store, &key_a).await);
        assert!(store
            .try_lock_renewal(&key_a)
            .await
            .expect("store")
            .is_some());
        assert!(!choice_held(&store, &key_b).await);
        assert!(read(&store, "choice-a", true).await.is_some());
        assert!(read(&store, "choice-a", false).await.is_some());
        assert!(store.remove(&key_a).await.expect("store").is_some());

        let renewal_guard = store
            .try_lock_renewal(&key_b)
            .await
            .expect("store")
            .expect("lock renewal b");
        assert!(!choice_held(&store, &key_b).await);
        drop(renewal_guard);

        // A fresh session under the same key has a choice lock of its own.
        let _ = insert_session(&store, &clock, "choice-a").await;
        assert!(!choice_held(&store, &key_a).await);
        drop(choice_guard);
    }

    /// The choice locks are a replica-local table beside the backend, keyed
    /// by session, with an entry only while a change of that session waits
    /// or runs, whether or not the session is held.
    #[tokio::test]
    async fn the_choice_table_holds_a_session_only_while_a_change_waits_or_runs() {
        let (clock, store) = store(4, 1);
        let key = insert_session(&store, &clock, "table").await;
        assert_eq!(store.choice_entries(), 0);
        let running = store.lock_choice(&key).await;
        assert_eq!(store.choice_entries(), 1);
        let mut waiting = Box::pin(store.lock_choice(&key));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut waiting)
                .await
                .is_err(),
            "the second change waits"
        );
        assert_eq!(store.choice_entries(), 1, "one entry for the session");
        drop(running);
        let next = waiting.await;
        assert_eq!(store.choice_entries(), 1);
        drop(next);
        assert_eq!(store.choice_entries(), 0);

        let gone = SessionKey::of_cookie("never-stored");
        let held = store.lock_choice(&gone).await;
        assert!(choice_held(&store, &gone).await);
        assert_eq!(store.choice_entries(), 1);
        drop(held);
        assert_eq!(store.choice_entries(), 0);
    }

    #[tokio::test]
    async fn clear_acting_for_atomically_returns_removed_pair_or_noop_and_preserves_snapshots() {
        let (clock, store) = store(4, 1);
        let key_a = insert_session(&store, &clock, "clear-a").await;
        let key_b = insert_session(&store, &clock, "clear-b").await;
        let first = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        let second = acting_for("urn:register:beta", "22222222-2222-4222-8222-222222222222");

        assert_eq!(store.clear_acting_for(&key_a).await, Ok(Some(None)));
        assert_eq!(
            choose(&store, &key_a, None, &first).await,
            ChoiceStored::Stored
        );
        assert_eq!(
            choose(&store, &key_b, None, &second).await,
            ChoiceStored::Stored
        );
        let snap = read(&store, "clear-a", true).await.expect("snapshot");

        assert_eq!(
            store.clear_acting_for(&key_a).await,
            Ok(Some(Some(first.clone())))
        );
        assert_eq!(store.clear_acting_for(&key_a).await, Ok(Some(None)));
        assert_eq!(snap.acting_for.as_ref(), Some(&first));
        assert_eq!(
            read(&store, "clear-a", true)
                .await
                .expect("live a")
                .acting_for,
            None
        );
        assert_eq!(
            read(&store, "clear-a", false)
                .await
                .expect("read a")
                .acting_for,
            None
        );
        assert_eq!(
            read(&store, "clear-b", true)
                .await
                .expect("live b")
                .acting_for
                .as_ref(),
            Some(&second)
        );
    }

    #[tokio::test]
    async fn clear_acting_for_returns_none_for_gone_expired_or_idle_sessions_without_touching() {
        let choice = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        for (label, idle, remove, advance) in [
            ("absent", None, false, 0),
            ("removed", None, true, 0),
            ("deadline", None, false, 3600),
            ("idle", Some(600), false, 600),
        ] {
            let (clock, base) = store(4, 1);
            let store = match idle {
                Some(seconds) => base.with_idle_lifetime(Duration::from_secs(seconds)),
                None => base,
            };
            let key = if label == "absent" {
                SessionKey::of_cookie(label)
            } else {
                let key = insert_session(&store, &clock, label).await;
                assert_eq!(
                    choose(&store, &key, None, &choice).await,
                    ChoiceStored::Stored,
                    "{label}"
                );
                key
            };
            if remove {
                assert!(
                    store.remove(&key).await.expect("store").is_some(),
                    "{label} remove"
                );
            }
            if advance > 0 {
                clock.advance(Duration::from_secs(advance));
            }
            assert_eq!(store.clear_acting_for(&key).await, Ok(None), "{label}");
            assert!(read(&store, label, false).await.is_none(), "{label} read");
            assert!(read(&store, label, true).await.is_none(), "{label} live");
            assert_eq!(
                store.session_count().await,
                Ok(0),
                "{label} not resurrected"
            );
        }

        let (clock, base) = store(4, 1);
        let store = base.with_idle_lifetime(Duration::from_secs(600));
        let key = insert_session(&store, &clock, "no-touch").await;
        clock.advance(Duration::from_secs(300));
        assert_eq!(
            choose(&store, &key, None, &choice).await,
            ChoiceStored::Stored
        );
        assert_eq!(store.clear_acting_for(&key).await, Ok(Some(Some(choice))));
        clock.advance(Duration::from_secs(300));
        assert_eq!(store.clear_acting_for(&key).await, Ok(None));
        assert_eq!(store.session_count().await, Ok(0));
    }

    #[tokio::test]
    async fn a_failing_backend_answers_unavailable_and_changes_nothing() {
        let (clock, store) = store(4, 1);
        let key = insert_session(&store, &clock, "a").await;
        store.fail_next();
        assert!(matches!(
            store.read(&key, true).await,
            Err(StoreError::Unavailable)
        ));
        assert!(
            read(&store, "a", true).await.is_some(),
            "only the next call"
        );
        store.fail_every(true);
        assert!(store.remove(&key).await.is_err());
        assert!(store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "b")
            )
            .await
            .is_err());
        assert_eq!(store.session_count().await, Err(StoreError::Unavailable));
        // The choice lock is replica-local and never fails.
        drop(store.lock_choice(&key).await);
        store.fail_every(false);
        assert_eq!(store.session_count().await, Ok(1), "nothing changed");
        assert!(read(&store, "a", true).await.is_some());
    }
}
