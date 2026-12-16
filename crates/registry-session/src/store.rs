// SPDX-License-Identifier: Apache-2.0

//! Bounded in-memory sessions and pending sign-ins.
//!
//! Nothing here survives a restart, so a restart signs everyone out. A cookie
//! carries only a random 256-bit identifier; the store is keyed by its SHA-256
//! digest, so the store never holds a value a browser presents. A session
//! holds the person's tokens per audience and the verified, allow-listed
//! who-am-I claims, never a raw ID token.

use std::collections::{HashMap, HashSet};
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
    renewal: Arc<tokio::sync::Mutex<()>>,
    /// Held by whoever changes this session's acting-for choice, so one change
    /// runs at a time.
    choice: Arc<tokio::sync::Mutex<()>>,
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
            choice: Arc::new(tokio::sync::Mutex::new(())),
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
    _held: tokio::sync::OwnedMutexGuard<()>,
}

/// The choice lock of one session, held while its chosen party changes, so
/// one change runs at a time.
pub struct ChoiceGuard {
    _held: tokio::sync::OwnedMutexGuard<()>,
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
    by_bearer: HashMap<BearerDigest, HashMap<Key, Instant>>,
    by_session: HashMap<Key, HashSet<BearerDigest>>,
}

impl ReviewIndex {
    fn remember(&mut self, key: Key, token: &BearerToken, expires_at: Instant) {
        let header = token.authorization_header_value();
        let bearer = header
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .expect("BearerToken always builds a valid Bearer header");
        let digest = digest(bearer);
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
    /// The call passes minted for these sessions, which end with them.
    passes: Option<Arc<PassTable>>,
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

    /// Every way a session ends comes here, and takes its call passes.
    fn take(&mut self, key: &Key) -> Option<Session> {
        let session = self.entries.remove(key)?;
        if let Some(review) = &mut self.review {
            review.remove(key);
        }
        if let Some(passes) = &self.passes {
            passes.revoke_session(key);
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
}

pub struct Store {
    clock: Arc<dyn Clock>,
    sessions: Mutex<Sessions>,
    pending: Mutex<HashMap<[u8; 32], PendingSignIn>>,
    maximum_sessions: usize,
    maximum_pending: usize,
    /// How long a session may go unused, when bounded.
    idle_lifetime: Option<Duration>,
    /// Where the refresh tokens of sessions that end without a sign-out go.
    ended: Option<EndedSessions>,
    expiry_journal: Option<Arc<Journal>>,
    /// How many sessions the store has admitted, which orders them.
    admitted: AtomicU64,
    /// How many reads the store has answered, which the read-count tests pin.
    #[cfg(test)]
    reads: std::sync::atomic::AtomicUsize,
}

/// How often a full store is swept for sessions that are over.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

impl Store {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, maximum_sessions: usize, maximum_pending: usize) -> Self {
        Self {
            clock,
            sessions: Mutex::new(Sessions::default()),
            pending: Mutex::new(HashMap::new()),
            maximum_sessions,
            maximum_pending,
            idle_lifetime: None,
            ended: None,
            expiry_journal: None,
            admitted: AtomicU64::new(0),
            #[cfg(test)]
            reads: std::sync::atomic::AtomicUsize::new(0),
        }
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

    /// End the call passes of each session with it, and sweep those of
    /// sessions already gone with the sessions that are over.
    pub fn attach_passes(&self, passes: Arc<PassTable>) {
        lock(&self.sessions).passes = Some(passes);
    }

    /// Enable the review index before the store starts admitting sessions.
    #[must_use]
    pub(crate) fn with_review_audience(mut self, audience: Option<&str>) -> Self {
        self.sessions
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .review = audience.map(|audience| ReviewIndex {
            audience: audience.to_owned(),
            by_bearer: HashMap::new(),
            by_session: HashMap::new(),
        });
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
    pub fn begin_sign_in(
        &self,
        cookie: &str,
        pending: PendingSignIn,
        lifetime: Duration,
    ) -> Result<(), Exhausted> {
        let mut pending = pending;
        let now = self.now();
        pending.expires_at = Some(now + lifetime);
        let mut entries = lock(&self.pending);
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
        outcome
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
    pub fn finish_sign_in(&self, cookie: &str) -> Option<PendingSignIn> {
        let pending = lock(&self.pending).remove(&digest(cookie))?;
        let now = self.now();
        if pending.expires_at.is_some_and(|end| end > now) {
            Some(pending)
        } else {
            self.release_pending(&pending);
            None
        }
    }

    /// Remove the pending sign-in behind `cookie`, live or expired, and queue
    /// its refresh tokens for revocation.
    pub fn abandon_sign_in(&self, cookie: &str) {
        let pending = lock(&self.pending).remove(&digest(cookie));
        if let Some(pending) = pending {
            self.release_pending(&pending);
        }
    }

    /// Remove every sign-in and session that is over, queue their refresh
    /// tokens for revocation, and let go the call passes past their
    /// deadline. Called on a timer, so tokens of sign-ins nobody returns to,
    /// and of sessions nobody presents again, do not wait for the store to
    /// fill. Returns how many sign-ins and sessions ended.
    pub fn reap(&self) -> (usize, usize) {
        let now = self.now();
        let mut expired_sign_ins = Vec::new();
        Self::take_expired_pending(&mut lock(&self.pending), now, &mut expired_sign_ins);
        for entry in &expired_sign_ins {
            self.release_pending(entry);
        }
        let (ended, passes) = {
            let mut sessions = lock(&self.sessions);
            sessions.last_sweep = Some(now);
            let over: Vec<Key> = sessions
                .entries
                .iter()
                .filter(|(_, held)| self.over(held, now))
                .map(|(key, _)| *key)
                .collect();
            let ended = over
                .iter()
                .filter_map(|key| sessions.take(key))
                .collect::<Vec<_>>();
            if let Some(review) = &mut sessions.review {
                review.reap(now);
            }
            // A pass minted while its session ended outlives it until here.
            if let Some(passes) = &sessions.passes {
                passes.retain_sessions(|key| sessions.entries.contains_key(key));
            }
            (ended, sessions.passes.clone())
        };
        // Passes past their deadline end here, so their end is written even
        // when no call presents them again.
        if let Some(passes) = passes {
            passes.reap();
        }
        for session in &ended {
            self.expire(session);
        }
        (expired_sign_ins.len(), ended.len())
    }

    /// Remove every session that is over from a full store, at most once per
    /// [`SWEEP_INTERVAL`], and return them.
    fn sweep(&self, sessions: &mut Sessions, now: Instant) -> Vec<Session> {
        if sessions
            .last_sweep
            .is_some_and(|last| now < last + SWEEP_INTERVAL)
        {
            return Vec::new();
        }
        sessions.last_sweep = Some(now);
        let over: Vec<Key> = sessions
            .entries
            .iter()
            .filter(|(_, held)| self.over(held, now))
            .map(|(key, _)| *key)
            .collect();
        over.iter().filter_map(|key| sessions.take(key)).collect()
    }

    /// Admit `session` under `key`. The person's own share is made first:
    /// their sessions that are over go, and at [`MAXIMUM_SESSIONS_PER_PERSON`]
    /// their oldest one ends. Only then is the store's own bound checked, and
    /// a full store first drops every session that is over, so a person signing
    /// in again never takes another slot. A refused insert ends only sessions
    /// that were over anyway; an admitted one returns the live sessions it
    /// ended. Insert is the last fallible step of a sign-in, because nothing
    /// brings an ended session back.
    pub fn insert(&self, key: &SessionKey, session: Session) -> Result<Replaced, Exhausted> {
        let mut session = session;
        let now = self.now();
        if session.external && session.deadline <= now {
            return Err(Exhausted);
        }
        session.last_seen = now;
        let person = Sessions::person(&session);
        let mut sessions = lock(&self.sessions);
        let mut over = Vec::new();
        let mut held: Vec<(u64, Key)> = Vec::new();
        for key in sessions.by_person.get(&person).cloned().unwrap_or_default() {
            let Some(candidate) = sessions.entries.get(&key) else {
                continue;
            };
            if self.over(candidate, now) {
                over.extend(sessions.take(&key));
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
            let replaced = held
                .into_iter()
                .take(excess)
                .filter_map(|(_, key)| sessions.take(&key))
                .collect();
            session.admitted = self.admitted.fetch_add(1, Ordering::Relaxed);
            sessions.add(*key, session);
            Ok(Replaced(replaced))
        };
        drop(sessions);
        for ended in &over {
            self.expire(ended);
        }
        outcome
    }

    /// The live session behind `key`, read at one instant. With `touch` the
    /// request counts as using it; a use that is not the person's own, such
    /// as a function host swapping a call pass, does not keep the session
    /// from going idle. A session past its absolute deadline or unused for
    /// the idle lifetime is removed, its refresh tokens queued for
    /// revocation, and not returned.
    pub fn read(&self, key: &SessionKey, touch: bool) -> Option<View> {
        self.count_read();
        let key = *key;
        let now = self.now();
        let mut sessions = lock(&self.sessions);
        if self.over(sessions.entries.get(&key)?, now) {
            self.end(sessions, &key);
            return None;
        }
        let session = sessions.entries.get_mut(&key)?;
        if touch {
            session.last_seen = now;
        }
        Some(Self::view(session, now))
    }

    /// Find a still-valid Casework credential, and the one live session that
    /// holds it, in one read without touching last-seen. A session past its
    /// idle or absolute deadline ends here as on a cookie read.
    pub(crate) fn review_read(&self, bearer: &str) -> ReviewMatch {
        self.count_read();
        let now = self.now();
        let mut sessions = lock(&self.sessions);
        let Some(candidates) = sessions
            .review
            .as_ref()
            .and_then(|review| review.by_bearer.get(&digest(bearer)))
        else {
            return ReviewMatch::Missing;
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
        let ended: Vec<_> = over.iter().filter_map(|key| sessions.take(key)).collect();
        drop(sessions);
        for session in &ended {
            self.expire(session);
        }
        found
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
        let ended = sessions.take(key);
        drop(sessions);
        if let Some(ended) = ended {
            self.expire(&ended);
        }
    }

    /// End the session behind `key`, which a door found holding an expired
    /// token it cannot renew. Its refresh tokens are queued for revocation,
    /// as for any session that ends without a sign-out.
    pub(crate) fn end_expired(&self, key: &SessionKey) {
        self.end(lock(&self.sessions), key);
    }

    /// The session's renewal lock, when no other renewal holds it.
    pub(crate) fn try_lock_renewal(&self, key: &SessionKey) -> Option<RenewalGuard> {
        let renewal = lock(&self.sessions).entries.get(key)?.renewal.clone();
        let held = renewal.try_lock_owned().ok()?;
        Some(RenewalGuard { _held: held })
    }

    /// The session's renewal lock, waited for until `until`. Nothing is
    /// answered when the session is gone or the wait ran out.
    pub(crate) async fn lock_renewal(
        &self,
        key: &SessionKey,
        until: tokio::time::Instant,
    ) -> Option<RenewalGuard> {
        let renewal = lock(&self.sessions).entries.get(key)?.renewal.clone();
        let held = tokio::time::timeout_at(until, renewal.lock_owned())
            .await
            .ok()?;
        Some(RenewalGuard { _held: held })
    }

    /// The session's choice lock. A session that is gone has no change to
    /// order: its lock is its own, and the read under it finds no session.
    pub(crate) async fn lock_choice(&self, key: &SessionKey) -> ChoiceGuard {
        let choice = lock(&self.sessions)
            .entries
            .get(key)
            .map(|session| session.choice.clone())
            .unwrap_or_default();
        ChoiceGuard {
            _held: choice.lock_owned().await,
        }
    }

    /// Update or clear the party the person chose to act for on a live session.
    ///
    /// Returns `false` if the session is absent or past its absolute or idle
    /// deadline, removing and expiring an ended session before returning.
    pub(crate) fn set_acting_for(
        &self,
        key: &SessionKey,
        acting_for: Option<ActingForContext>,
    ) -> bool {
        self.replace_acting_for(key, acting_for).is_some()
    }

    /// Atomically clear the party the person chose to act for on a live
    /// session, returning the pair that was removed.
    ///
    /// Returns `None` if the session is absent or past its absolute or idle
    /// deadline (removing and expiring an ended session before returning),
    /// `Some(None)` if the live session held no choice, and `Some(Some(pair))`
    /// if `pair` was removed.
    pub(crate) fn clear_acting_for(&self, key: &SessionKey) -> Option<Option<ActingForContext>> {
        self.replace_acting_for(key, None)
    }

    fn replace_acting_for(
        &self,
        key: &SessionKey,
        acting_for: Option<ActingForContext>,
    ) -> Option<Option<ActingForContext>> {
        let key = *key;
        let mut sessions = lock(&self.sessions);
        let now = self.now();
        let session = sessions.entries.get_mut(&key)?;
        if self.over(session, now) {
            let ended = sessions.take(&key);
            drop(sessions);
            if let Some(ended) = ended {
                self.expire(&ended);
            }
            return None;
        }
        Some(std::mem::replace(&mut session.acting_for, acting_for))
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
    pub(crate) fn renewal_read(&self, key: &SessionKey, audience: &str) -> Option<RenewalRead> {
        self.count_read();
        let key = *key;
        let now = self.now();
        let sessions = lock(&self.sessions);
        let session = sessions.entries.get(&key)?;
        if self.over(session, now) {
            self.end(sessions, &key);
            return None;
        }
        let grant = session
            .audiences
            .iter()
            .find(|grant| grant.audience == audience)?;
        Some(RenewalRead {
            now,
            access: Self::access_from_grant(session, grant),
            refresh_token: grant.refresh_token.clone()?,
            subject: session.subject.clone(),
        })
    }

    /// Store a renewal for `audience`: the new access token and expiry, and
    /// the rotated refresh token when the issuer rotated it. When the session or
    /// the audience is gone the renewal is handed back, so the caller can
    /// revoke the rotated refresh token it carries.
    pub fn apply_renewed(
        &self,
        key: &SessionKey,
        audience: &str,
        renewed: Renewed,
    ) -> Result<(), Renewed> {
        let key = *key;
        let mut sessions = lock(&self.sessions);
        let now = self.now();
        let Sessions {
            entries, review, ..
        } = &mut *sessions;
        let Some(session) = entries.get_mut(&key) else {
            return Err(renewed);
        };
        if self.over(session, now) {
            let ended = sessions.take(&key);
            drop(sessions);
            if let Some(ended) = ended {
                self.expire(&ended);
            }
            return Err(renewed);
        }
        let Some(grant) = session
            .audiences
            .iter_mut()
            .find(|grant| grant.audience == audience)
        else {
            return Err(renewed);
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
        Ok(())
    }

    /// Record that the issuer could not be reached for the session's renewal:
    /// no renewal is asked for until the backoff passes.
    pub fn note_unavailable(&self, key: &SessionKey) {
        let now = self.now();
        let mut sessions = lock(&self.sessions);
        if let Some(session) = sessions.entries.get_mut(key) {
            let failures = session.backoff.map_or(1, |backoff| backoff.failures + 1);
            let doublings = failures.saturating_sub(1).min(4);
            let delay = (FIRST_BACKOFF * 2u32.pow(doublings)).min(MAXIMUM_BACKOFF);
            session.backoff = Some(Backoff {
                failures,
                retry_after: now + delay,
            });
        }
    }

    /// End the session and return it, so the caller can revoke its tokens.
    pub fn remove(&self, key: &SessionKey) -> Option<Session> {
        lock(&self.sessions).take(key)
    }

    /// How many sessions the store holds, expired or not.
    #[must_use]
    pub fn session_count(&self) -> usize {
        lock(&self.sessions).entries.len()
    }

    #[cfg(test)]
    pub(crate) fn review_index_membership(&self, key: &SessionKey, bearer: &str) -> (bool, bool) {
        let sessions = lock(&self.sessions);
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

    #[test]
    fn a_pending_sign_in_is_single_use_and_bounded() {
        let (_clock, store) = store(1, 1);
        let lifetime = Duration::from_secs(60);
        store.begin_sign_in("a", pending(), lifetime).expect("room");
        assert_eq!(
            store.begin_sign_in("b", pending(), lifetime),
            Err(Exhausted)
        );
        let finished = store.finish_sign_in("a").expect("pending");
        assert_eq!(finished.kind, "citizen");
        assert_eq!(finished.return_to, "/apply/");
        assert!(store.finish_sign_in("a").is_none());
        store
            .begin_sign_in("b", pending(), lifetime)
            .expect("room again");
    }

    #[test]
    fn an_expired_pending_sign_in_is_refused_and_evicted_to_make_room() {
        let (clock, store) = store(1, 1);
        store
            .begin_sign_in("a", pending(), Duration::from_secs(60))
            .expect("room");
        clock.advance(Duration::from_secs(61));
        store
            .begin_sign_in("b", pending(), Duration::from_secs(60))
            .expect("the expired entry made room");
        assert!(store.finish_sign_in("a").is_none());
        let (clock, store) = self::store(1, 1);
        store
            .begin_sign_in("a", pending(), Duration::from_secs(60))
            .expect("room");
        clock.advance(Duration::from_secs(61));
        assert!(store.finish_sign_in("a").is_none());
    }

    #[test]
    fn a_session_is_live_until_its_absolute_deadline() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let live = store.read(&SessionKey::of_cookie("a"), true).expect("live");
        assert_eq!(live.kind, "citizen");
        assert!(store
            .read(&SessionKey::of_cookie("unknown"), true)
            .is_none());
        clock.advance(Duration::from_secs(3599));
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_some());
        clock.advance(Duration::from_secs(1));
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_none());
        assert_eq!(store.session_count(), 0, "an expired session is removed");
    }

    #[tokio::test]
    async fn the_renewal_lock_is_one_per_session() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let _ = store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "p2"),
            )
            .expect("room");
        let (a, b) = (SessionKey::of_cookie("a"), SessionKey::of_cookie("b"));
        let held = store.try_lock_renewal(&a).expect("free");
        assert!(
            store.try_lock_renewal(&a).is_none(),
            "one renewal at a time"
        );
        assert!(
            store.try_lock_renewal(&b).is_some(),
            "each session has its own"
        );
        let until = tokio::time::Instant::now() + Duration::from_millis(10);
        assert!(
            store.lock_renewal(&a, until).await.is_none(),
            "a waiter gives up at its deadline"
        );
        drop(held);
        let until = tokio::time::Instant::now() + Duration::from_secs(5);
        assert!(store.lock_renewal(&a, until).await.is_some());
        assert!(store.remove(&a).is_some());
        assert!(
            store.try_lock_renewal(&a).is_none(),
            "a session that is gone"
        );
    }

    #[test]
    fn a_session_holds_tokens_per_audience() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let access = store
            .read(&SessionKey::of_cookie("a"), false)
            .and_then(|view| view.access("urn:person"))
            .expect("person token");
        assert_eq!(
            access.token.authorization_header_value(),
            "Bearer access-person"
        );
        assert_eq!(access.expires_at, clock.now() + Duration::from_secs(300));
        assert!(store
            .read(&SessionKey::of_cookie("a"), false)
            .and_then(|view| view.access("urn:missing"))
            .is_none());
        assert!(store
            .read(&SessionKey::of_cookie("unknown"), false)
            .and_then(|view| view.access("urn:person"))
            .is_none());
        assert_eq!(
            store
                .renewal_read(&SessionKey::of_cookie("a"), "urn:person")
                .map(|read| read.refresh_token)
                .expect("refresh")
                .expose(),
            "refresh-person"
        );
        assert!(store
            .renewal_read(&SessionKey::of_cookie("a"), "urn:other")
            .map(|read| read.refresh_token)
            .is_none());
    }

    #[test]
    fn a_renewal_replaces_the_token_and_the_rotated_refresh_token() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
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
            .is_ok());
        let access = store
            .read(&SessionKey::of_cookie("a"), false)
            .and_then(|view| view.access("urn:person"))
            .expect("token");
        assert_eq!(
            access.token.authorization_header_value(),
            "Bearer access-new"
        );
        assert_eq!(access.expires_at, later);
        assert_eq!(
            store
                .renewal_read(&SessionKey::of_cookie("a"), "urn:person")
                .map(|read| read.refresh_token)
                .expect("refresh")
                .expose(),
            "refresh-new"
        );
        // An issuer that does not rotate leaves the held refresh token alone.
        assert!(store
            .apply_renewed(&SessionKey::of_cookie("a"), "urn:person", renewed(None))
            .is_ok());
        assert_eq!(
            store
                .renewal_read(&SessionKey::of_cookie("a"), "urn:person")
                .map(|read| read.refresh_token)
                .expect("refresh")
                .expose(),
            "refresh-new"
        );
        assert!(store
            .apply_renewed(&SessionKey::of_cookie("a"), "urn:missing", renewed(None))
            .is_err());
        // A renewal for a session that is gone comes back with its rotated
        // refresh token.
        let handed_back = store
            .apply_renewed(
                &SessionKey::of_cookie("unknown"),
                "urn:person",
                renewed(Some("refresh-rotated")),
            )
            .expect_err("the session is gone");
        assert_eq!(
            handed_back.refresh_token.expect("rotated").expose(),
            "refresh-rotated"
        );
    }

    #[test]
    fn claims_are_the_allow_listed_values_the_session_was_made_with() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let claims = store
            .read(&SessionKey::of_cookie("a"), false)
            .map(|view| view.claims)
            .expect("claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims["sub"], "p1");
        assert!(store
            .read(&SessionKey::of_cookie("unknown"), false)
            .map(|view| view.claims)
            .is_none());
    }

    #[test]
    fn removing_a_session_returns_it_with_its_refresh_tokens() {
        let (clock, store) = store(4, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let removed = store.remove(&SessionKey::of_cookie("a")).expect("session");
        let tokens = removed.refresh_tokens();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].expose(), "refresh-person");
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_none());
        assert!(store.remove(&SessionKey::of_cookie("a")).is_none());
    }

    #[test]
    fn a_person_signing_in_again_replaces_their_oldest_session() {
        let (clock, store) = store(MAXIMUM_SESSIONS_PER_PERSON + 1, 1);
        let cookies: Vec<String> = (0..3 * MAXIMUM_SESSIONS_PER_PERSON)
            .map(|index| format!("a{index}"))
            .collect();
        for cookie in &cookies {
            let replaced = store
                .insert(
                    &SessionKey::of_cookie(cookie),
                    session_for(&clock, "https://id.example", "a"),
                )
                .expect("the person's own share");
            assert!(replaced.len() <= 1);
        }
        let (replaced, held) = cookies.split_at(cookies.len() - MAXIMUM_SESSIONS_PER_PERSON);
        assert!(replaced
            .iter()
            .all(|cookie| store.read(&SessionKey::of_cookie(cookie), true).is_none()));
        assert!(held
            .iter()
            .all(|cookie| store.read(&SessionKey::of_cookie(cookie), true).is_some()));
        let replaced = store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "b"),
            )
            .expect("room for another person");
        assert!(replaced.is_empty());
        assert_eq!(
            store
                .insert(
                    &SessionKey::of_cookie("c"),
                    session_for(&clock, "https://id.example", "c")
                )
                .unwrap_err(),
            Exhausted
        );
        let replaced = store
            .insert(
                &SessionKey::of_cookie("a-again"),
                session_for(&clock, "https://id.example", "a"),
            )
            .expect("a full store still replaces");
        assert_eq!(replaced.len(), 1);
        assert!(store.read(&SessionKey::of_cookie(&held[0]), true).is_none());
        assert!(store.read(&SessionKey::of_cookie("b"), true).is_some());
    }

    #[test]
    fn the_same_subject_at_another_issuer_is_another_person() {
        let (clock, store) = store(MAXIMUM_SESSIONS_PER_PERSON * 2, 1);
        for index in 0..MAXIMUM_SESSIONS_PER_PERSON {
            let _ = store
                .insert(
                    &SessionKey::of_cookie(&format!("x{index}")),
                    session_for(&clock, "https://one.example", "a"),
                )
                .expect("room");
        }
        let replaced = store
            .insert(
                &SessionKey::of_cookie("y"),
                session_for(&clock, "https://two.example", "a"),
            )
            .expect("room");
        assert!(replaced.is_empty());
        assert!(store.read(&SessionKey::of_cookie("x0"), true).is_some());
    }

    #[test]
    fn a_session_an_insert_ended_stays_ended_and_is_handed_over_for_revocation() {
        let (clock, store) = store(8, 1);
        for index in 0..MAXIMUM_SESSIONS_PER_PERSON {
            let _ = store
                .insert(
                    &SessionKey::of_cookie(&format!("a{index}")),
                    session_for(&clock, "https://id.example", "a"),
                )
                .expect("room");
        }
        let replaced = store
            .insert(
                &SessionKey::of_cookie("new"),
                session_for(&clock, "https://id.example", "a"),
            )
            .expect("replaces the oldest");
        assert!(store.read(&SessionKey::of_cookie("a0"), true).is_none());
        assert_eq!(replaced.sessions().count(), 1);
        assert!(replaced
            .sessions()
            .all(|session| !session.refresh_tokens().is_empty()));
        store
            .remove(&SessionKey::of_cookie("new"))
            .expect("the new session");
        assert!(store.read(&SessionKey::of_cookie("a0"), true).is_none());
    }

    #[test]
    fn an_expired_session_makes_room_and_is_not_counted_against_the_share() {
        let (clock, store) = store(1, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("old"),
                session_for(&clock, "https://id.example", "a"),
            )
            .expect("room");
        clock.advance(Duration::from_secs(3601));
        let _ = store
            .insert(
                &SessionKey::of_cookie("new"),
                session_for(&clock, "https://id.example", "b"),
            )
            .expect("the expired session made room");
        assert!(store.read(&SessionKey::of_cookie("new"), true).is_some());
        assert!(store.read(&SessionKey::of_cookie("old"), true).is_none());
    }

    #[test]
    fn a_refused_insert_changes_nothing() {
        let (clock, store) = store(1, 1);
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "a"),
            )
            .expect("room");
        assert!(store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "b")
            )
            .is_err());
        assert_eq!(store.session_count(), 1);
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_some());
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

    #[test]
    fn a_session_unused_for_the_idle_lifetime_ends_and_use_extends_it() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 4, 1).with_idle_lifetime(Duration::from_secs(600));
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        clock.advance(Duration::from_secs(599));
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_some());
        clock.advance(Duration::from_secs(599));
        assert!(
            store.read(&SessionKey::of_cookie("a"), true).is_some(),
            "the check at 599 s counted as use"
        );
        clock.advance(Duration::from_secs(600));
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_none());
        assert_eq!(store.session_count(), 0);
    }

    #[test]
    fn a_full_store_evicts_idle_sessions_first_and_then_refuses() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 2, 1).with_idle_lifetime(Duration::from_secs(600));
        let _ = store
            .insert(
                &SessionKey::of_cookie("a"),
                session_for(&clock, "https://id.example", "p1"),
            )
            .expect("room");
        let _ = store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "p2"),
            )
            .expect("room");
        assert_eq!(
            store
                .insert(
                    &SessionKey::of_cookie("c"),
                    session_for(&clock, "https://id.example", "p3")
                )
                .unwrap_err(),
            Exhausted
        );
        clock.advance(Duration::from_secs(300));
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_some());
        clock.advance(Duration::from_secs(400));
        // "b" was last used 700 s ago, "a" 400 s ago.
        let _ = store
            .insert(
                &SessionKey::of_cookie("c"),
                session_for(&clock, "https://id.example", "p3"),
            )
            .expect("the idle session made room");
        assert!(store.read(&SessionKey::of_cookie("b"), true).is_none());
        assert!(store.read(&SessionKey::of_cookie("a"), true).is_some());
        assert!(store.read(&SessionKey::of_cookie("c"), true).is_some());
        assert_eq!(
            store
                .insert(
                    &SessionKey::of_cookie("d"),
                    session_for(&clock, "https://id.example", "p4")
                )
                .unwrap_err(),
            Exhausted,
            "nothing else is idle"
        );
    }

    #[test]
    fn expiry_paths_remove_both_review_index_entries() {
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
            let _ = store.insert(&key, session).expect("room");
            assert_eq!(
                store.review_index_membership(&key, "access-person"),
                (true, true)
            );
            clock.advance(Duration::from_secs(11));
            match operation {
                "reap" => assert_eq!(store.reap().1, 1),
                "cookie" => assert!(store.read(&key, true).is_none()),
                "unrefreshable" => {
                    let view = store.read(&key, false).expect("live");
                    assert!(matches!(view.grant("urn:other"), Grant::Over));
                    store.end_expired(&key);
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
                    .is_err()),
                "sweep" => {
                    let _ = store
                        .insert(
                            &SessionKey::of_cookie("other-session"),
                            session_for(&clock, "https://id.example", "other-person"),
                        )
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

    #[test]
    fn the_person_index_follows_every_way_a_session_leaves() {
        let clock = Arc::new(ManualClock::new());
        let store = Store::new(clock.clone(), 10, 1).with_idle_lifetime(Duration::from_secs(600));
        let indexed = |store: &Store| lock(&store.sessions).by_person.len();
        for (cookie, person) in [("a", "p1"), ("b", "p1"), ("c", "p2")] {
            let _ = store
                .insert(
                    &SessionKey::of_cookie(cookie),
                    session_for(&clock, "https://id.example", person),
                )
                .expect("room");
        }
        assert_eq!(indexed(&store), 2);
        assert!(store.remove(&SessionKey::of_cookie("c")).is_some());
        assert_eq!(indexed(&store), 1);
        // The person's sessions replaced by their share leave the index too.
        for cookie in ["d", "e"] {
            let _ = store
                .insert(
                    &SessionKey::of_cookie(cookie),
                    session_for(&clock, "https://id.example", "p1"),
                )
                .expect("room");
        }
        assert_eq!(
            lock(&store.sessions)
                .by_person
                .values()
                .next()
                .map(Vec::len),
            Some(3)
        );
        assert_eq!(store.session_count(), 3);
        clock.advance(Duration::from_secs(600));
        assert!(store.read(&SessionKey::of_cookie("d"), true).is_none());
        let _ = store.read(&SessionKey::of_cookie("e"), true);
        let _ = store.read(&SessionKey::of_cookie("a"), true);
        let _ = store.read(&SessionKey::of_cookie("b"), true);
        assert_eq!(store.session_count(), 0);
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
        let _ = store
            .insert(&SessionKey::of_cookie("a"), first)
            .expect("room");
        clock.advance(Duration::from_secs(600));
        let _ = store
            .insert(
                &SessionKey::of_cookie("b"),
                session_for(&clock, "https://id.example", "p2"),
            )
            .expect("the idle session made room");
        tokio::time::timeout(Duration::from_secs(5), async {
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

    async fn until_revoked(issuer: &crate::grants::fake::FakeIssuer, token: &RefreshToken) {
        tokio::time::timeout(Duration::from_secs(5), async {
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
        store
            .begin_sign_in("a", held, Duration::from_secs(60))
            .expect("room");
        clock.advance(Duration::from_secs(61));
        assert!(store.finish_sign_in("a").is_none());
        until_revoked(&issuer, &refresh).await;
    }

    #[tokio::test]
    async fn the_hops_tokens_of_a_pending_sign_in_evicted_for_room_are_revoked() {
        let (clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        store
            .begin_sign_in("a", held, Duration::from_secs(60))
            .expect("room");
        clock.advance(Duration::from_secs(61));
        let (newcomer, newcomer_refresh) = make();
        store
            .begin_sign_in("b", newcomer, Duration::from_secs(60))
            .expect("the expired entry made room");
        until_revoked(&issuer, &refresh).await;
        assert!(!issuer.family_revoked(&newcomer_refresh));
    }

    #[tokio::test]
    async fn a_reap_revokes_expired_sign_ins_and_sessions_and_spares_live_ones() {
        let (clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        store
            .begin_sign_in("a", held, Duration::from_secs(60))
            .expect("room");
        let (access_token, expires_at, session_refresh) = issuer.sign_in("urn:person");
        let mut session = session_for(&clock, "https://id.example", "p1");
        session.audiences = vec![AudienceGrant {
            audience: "urn:person".to_owned(),
            access_token,
            expires_at,
            issued_at: clock.now(),
            refresh_token: Some(session_refresh.clone()),
        }];
        let _ = store
            .insert(&SessionKey::of_cookie("s"), session)
            .expect("room");
        assert_eq!(store.reap(), (0, 0));
        clock.advance(Duration::from_secs(61));
        assert_eq!(store.reap(), (1, 0), "the session is not over");
        until_revoked(&issuer, &refresh).await;
        assert!(!issuer.family_revoked(&session_refresh));
        clock.advance(Duration::from_secs(3600));
        assert_eq!(store.reap(), (0, 1));
        until_revoked(&issuer, &session_refresh).await;
        assert_eq!(store.session_count(), 0);
        assert_eq!(lock(&store.sessions).by_person.len(), 0);
    }

    #[tokio::test]
    async fn abandoning_a_live_sign_in_revokes_its_tokens() {
        let (_clock, issuer, store, make) = with_issuer();
        let (held, refresh) = make();
        store
            .begin_sign_in("a", held, Duration::from_secs(60))
            .expect("room");
        store.abandon_sign_in("a");
        until_revoked(&issuer, &refresh).await;
        assert!(store.finish_sign_in("a").is_none());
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

    fn insert_session(store: &Store, clock: &ManualClock, cookie: &str) -> SessionKey {
        let key = SessionKey::of_cookie(cookie);
        let session = session_for(clock, "https://id.example", cookie);
        let _ = store.insert(&key, session).expect("room");
        key
    }

    #[test]
    fn acting_for_choice_starts_none_switches_isolated_snapshots_and_clears() {
        let (clock, store) = store(4, 1);
        let key_a = insert_session(&store, &clock, "session-a");
        let key_b = insert_session(&store, &clock, "session-b");
        let check = |key: &SessionKey, want: Option<&ActingForContext>, label: &str| {
            let live = store.read(key, true).expect(label);
            let still = store.read(key, false).expect(label);
            assert!(live.acting_for.as_ref() == want, "{label} live");
            assert!(still.acting_for.as_ref() == want, "{label} read");
            live
        };
        let first = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        let second = acting_for("urn:register:beta", "22222222-2222-4222-8222-222222222222");
        let _ = check(&key_a, None, "initial");
        assert!(store.set_acting_for(&key_a, Some(first.clone())), "first");
        let snap = check(&key_a, Some(&first), "first");
        let _ = check(&key_b, None, "other after first");
        assert!(store.set_acting_for(&key_a, Some(second.clone())), "switch");
        assert!(snap.acting_for.as_ref() == Some(&first), "snapshot intact");
        let _ = check(&key_a, Some(&second), "switched");
        let _ = check(&key_b, None, "other after switch");
        assert!(store.set_acting_for(&key_a, None), "clear");
        let _ = check(&key_a, None, "cleared");
    }

    #[test]
    fn acting_for_updates_refuse_gone_removed_idle_and_expired_sessions() {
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
                insert_session(&store, &clock, label)
            };
            if remove {
                assert!(store.set_acting_for(&key, Some(choice.clone())), "set");
                assert!(store.remove(&key).is_some(), "remove");
            }
            if advance > 0 {
                clock.advance(Duration::from_secs(advance));
            }
            assert!(!store.set_acting_for(&key, Some(choice.clone())), "{label}");
            assert!(!store.set_acting_for(&key, None), "{label} clear");
            assert!(store.read(&key, false).is_none(), "{label} read");
            assert!(store.read(&key, true).is_none(), "{label} live");
            assert_eq!(store.session_count(), 0, "{label} not resurrected");
        }
    }

    #[test]
    fn acting_for_debug_omits_raw_party_and_register() {
        let (clock, store) = store(4, 1);
        let key = insert_session(&store, &clock, "debug");
        let register = "urn:register:debug-canary";
        let party = "33333333-3333-4333-8333-333333333333";
        assert!(store.set_acting_for(&key, Some(acting_for(register, party))));
        let live = store.read(&key, true).expect("live");
        let session = store.remove(&key).expect("session");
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
        let key_a = insert_session(&store, &clock, "choice-a");
        let key_b = insert_session(&store, &clock, "choice-b");

        let choice_guard = store.lock_choice(&key_a).await;
        assert!(choice_held(&store, &key_a).await);
        assert!(store.try_lock_renewal(&key_a).is_some());
        assert!(!choice_held(&store, &key_b).await);
        assert!(store.read(&key_a, true).is_some());
        assert!(store.read(&key_a, false).is_some());
        assert!(store.remove(&key_a).is_some());

        let renewal_guard = store.try_lock_renewal(&key_b).expect("lock renewal b");
        assert!(!choice_held(&store, &key_b).await);
        drop(renewal_guard);

        // A fresh session under the same key has a choice lock of its own.
        let _ = insert_session(&store, &clock, "choice-a");
        assert!(!choice_held(&store, &key_a).await);
        drop(choice_guard);
    }

    #[test]
    fn clear_acting_for_atomically_returns_removed_pair_or_noop_and_preserves_snapshots() {
        let (clock, store) = store(4, 1);
        let key_a = insert_session(&store, &clock, "clear-a");
        let key_b = insert_session(&store, &clock, "clear-b");
        let first = acting_for("urn:register:alpha", "11111111-1111-4111-8111-111111111111");
        let second = acting_for("urn:register:beta", "22222222-2222-4222-8222-222222222222");

        assert_eq!(store.clear_acting_for(&key_a), Some(None));
        assert!(store.set_acting_for(&key_a, Some(first.clone())));
        assert!(store.set_acting_for(&key_b, Some(second.clone())));
        let snap = store.read(&key_a, true).expect("snapshot");

        assert_eq!(store.clear_acting_for(&key_a), Some(Some(first.clone())));
        assert_eq!(store.clear_acting_for(&key_a), Some(None));
        assert_eq!(snap.acting_for.as_ref(), Some(&first));
        assert_eq!(store.read(&key_a, true).expect("live a").acting_for, None);
        assert_eq!(store.read(&key_a, false).expect("read a").acting_for, None);
        assert_eq!(
            store
                .read(&key_b, true)
                .expect("live b")
                .acting_for
                .as_ref(),
            Some(&second)
        );
    }

    #[test]
    fn clear_acting_for_returns_none_for_gone_expired_or_idle_sessions_without_touching() {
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
                let key = insert_session(&store, &clock, label);
                assert!(store.set_acting_for(&key, Some(choice.clone())), "{label}");
                key
            };
            if remove {
                assert!(store.remove(&key).is_some(), "{label} remove");
            }
            if advance > 0 {
                clock.advance(Duration::from_secs(advance));
            }
            assert_eq!(store.clear_acting_for(&key), None, "{label}");
            assert!(store.read(&key, false).is_none(), "{label} read");
            assert!(store.read(&key, true).is_none(), "{label} live");
            assert_eq!(store.session_count(), 0, "{label} not resurrected");
        }

        let (clock, base) = store(4, 1);
        let store = base.with_idle_lifetime(Duration::from_secs(600));
        let key = insert_session(&store, &clock, "no-touch");
        clock.advance(Duration::from_secs(300));
        assert!(store.set_acting_for(&key, Some(choice.clone())));
        assert_eq!(store.clear_acting_for(&key), Some(Some(choice)));
        clock.advance(Duration::from_secs(300));
        assert_eq!(store.clear_acting_for(&key), None);
        assert_eq!(store.session_count(), 0);
    }
}
