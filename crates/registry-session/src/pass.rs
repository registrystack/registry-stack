// SPDX-License-Identifier: Apache-2.0

//! Call passes: what a service function holds in place of a product token.
//!
//! When a page calls a function, the check mints a pass and gives it to the
//! function's host instead of the person's token. The host calls a product
//! through the gateway's internal listener with the pass, and the pass door
//! swaps it for the person's token, one declared module at a time, until the
//! pass's deadline. The table holds each pass by its digest, so it never holds
//! a value the host presents, and bounds how many are live per session and in
//! total: a call over a bound is refused at once.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::config::CallPassesConfig;
use crate::store::{random_token, SessionKey, TOKEN_LENGTH};

/// The prefix every pass starts with, so a pass is recognisable in a leaked
/// log line or a secret scanner's rule.
pub const PASS_PREFIX: &str = "rcp_";

/// The length of a pass: the prefix and a base64url encoding of 32 random
/// bytes.
pub const PASS_LENGTH: usize = PASS_PREFIX.len() + TOKEN_LENGTH;

/// Whether `value` has the shape of a pass this service issues.
#[must_use]
pub fn well_formed_pass(value: &str) -> bool {
    value.len() == PASS_LENGTH
        && value.starts_with(PASS_PREFIX)
        && value[PASS_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn digest(pass: &str) -> [u8; 32] {
    Sha256::digest(pass.as_bytes()).into()
}

/// Who a pass acts for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PassHolder {
    /// A person signed in through a page of the service: the pass reaches
    /// what their session reaches, while the session lives.
    Person {
        /// The session the pass was minted for.
        session: SessionKey,
        /// The session's sign-in kind.
        kind: String,
    },
}

/// What one pass allows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassGrant {
    pub holder: PassHolder,
    /// The function the pass was minted for.
    pub function: String,
    /// The modules the pass may reach: those the function declares that
    /// admit the holder's sign-in kind.
    pub modules: Vec<String>,
    /// The call the pass belongs to, as the function's host was told it.
    pub call_id: String,
    /// When the pass stops working.
    pub deadline: Instant,
}

impl PassGrant {
    /// Whether the pass may reach the module `id`.
    #[must_use]
    pub fn reaches(&self, id: &str) -> bool {
        self.modules.iter().any(|module| module == id)
    }

    fn session(&self) -> SessionKey {
        match &self.holder {
            PassHolder::Person { session, .. } => *session,
        }
    }
}

/// Why no pass was minted.
#[derive(Debug, thiserror::Error)]
pub enum MintError {
    /// The session, or the table, holds as many live passes as it may.
    #[error("the call pass table is full")]
    Busy,
    /// The operating system's random source failed.
    #[error(transparent)]
    Random(#[from] registry_platform_crypto::RandomTokenError),
}

/// A minted pass: the value given to the function's host once, wiped when
/// dropped.
pub struct Pass(Zeroizing<String>);

impl Pass {
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Pass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Pass(..)")
    }
}

/// The live passes, each held by its digest.
pub struct PassTable {
    clock: Arc<dyn Clock>,
    maximum_per_session: usize,
    maximum_live: usize,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    grants: HashMap<[u8; 32], PassGrant>,
    /// The digests of each session's live passes.
    per_session: HashMap<SessionKey, Vec<[u8; 32]>>,
}

impl Inner {
    fn remove(&mut self, key: &[u8; 32]) -> Option<PassGrant> {
        let grant = self.grants.remove(key)?;
        let session = grant.session();
        if let Some(keys) = self.per_session.get_mut(&session) {
            keys.retain(|held| held != key);
            if keys.is_empty() {
                self.per_session.remove(&session);
            }
        }
        Some(grant)
    }

    /// Remove every pass of `session`; how many there were.
    fn remove_session(&mut self, session: &SessionKey) -> usize {
        let keys = self.per_session.remove(session).unwrap_or_default();
        for key in &keys {
            self.grants.remove(key);
        }
        keys.len()
    }

    fn reap(&mut self, now: Instant) {
        let over: Vec<[u8; 32]> = self
            .grants
            .iter()
            .filter(|(_, grant)| grant.deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in over {
            self.remove(&key);
        }
    }

    fn full(&self, session: SessionKey, per_session: usize, live: usize) -> bool {
        self.grants.len() >= live
            || self.per_session.get(&session).map_or(0, Vec::len) >= per_session
    }
}

impl fmt::Debug for PassTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PassTable")
            .field("live", &self.live())
            .finish_non_exhaustive()
    }
}

impl PassTable {
    #[must_use]
    pub fn new(limits: CallPassesConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            maximum_per_session: limits.maximum_per_session.get() as usize,
            maximum_live: limits.maximum_live.get() as usize,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// The table's own reading of the clock.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while the lock was held leaves the maps consistent: every
        // change is one insert or one remove.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Mint a pass for `grant`. A session, or the table, at its bound is
    /// refused busy once the passes past their deadline are gone.
    pub fn mint(&self, grant: PassGrant) -> Result<Pass, MintError> {
        self.mint_drawn(grant, || Ok(format!("{PASS_PREFIX}{}", random_token()?)))
    }

    /// [`PassTable::mint`] with the pass drawn by `draw`.
    fn mint_drawn(
        &self,
        grant: PassGrant,
        draw: impl FnOnce() -> Result<String, registry_platform_crypto::RandomTokenError>,
    ) -> Result<Pass, MintError> {
        let session = grant.session();
        let mut inner = self.inner();
        if inner.full(session, self.maximum_per_session, self.maximum_live) {
            inner.reap(self.clock.now());
            if inner.full(session, self.maximum_per_session, self.maximum_live) {
                return Err(MintError::Busy);
            }
        }
        let pass = Zeroizing::new(draw()?);
        let key = digest(&pass);
        if inner.grants.contains_key(&key) {
            // Two equal draws of 256 random bits: the source is broken. The
            // live pass keeps its grant.
            return Err(MintError::Busy);
        }
        inner.grants.insert(key, grant);
        inner.per_session.entry(session).or_default().push(key);
        Ok(Pass(pass))
    }

    /// Remove every pass of a session that has ended; how many there were.
    pub fn revoke_session(&self, session: &SessionKey) -> usize {
        self.inner().remove_session(session)
    }

    /// Keep only the passes of the sessions `live` admits.
    pub fn retain_sessions(&self, live: impl Fn(&SessionKey) -> bool) {
        let mut inner = self.inner();
        let gone: Vec<SessionKey> = inner
            .per_session
            .keys()
            .filter(|session| !live(session))
            .copied()
            .collect();
        for session in &gone {
            inner.remove_session(session);
        }
    }

    /// The grant of a live pass. A pass of the wrong shape, unknown, or past
    /// its deadline finds nothing; one past its deadline is removed.
    #[must_use]
    pub fn find(&self, pass: &str) -> Option<PassGrant> {
        if !well_formed_pass(pass) {
            return None;
        }
        let key = digest(pass);
        let now = self.clock.now();
        let mut inner = self.inner();
        let grant = inner.grants.get(&key)?;
        if grant.deadline <= now {
            inner.remove(&key);
            return None;
        }
        Some(grant.clone())
    }

    /// Give back a pass before its deadline. Whether a live pass was
    /// released.
    pub fn release(&self, pass: &str) -> bool {
        if !well_formed_pass(pass) {
            return false;
        }
        let now = self.clock.now();
        let mut inner = self.inner();
        inner
            .remove(&digest(pass))
            .is_some_and(|grant| grant.deadline > now)
    }

    /// How many passes the table holds, including any past their deadline
    /// that no call has reaped yet.
    #[must_use]
    pub fn live(&self) -> usize {
        self.inner().grants.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use registry_platform_yaml::BoundedU32;

    use super::*;
    use crate::clock::ManualClock;

    fn table(per_session: u32, live: u32) -> (Arc<ManualClock>, PassTable) {
        let clock = Arc::new(ManualClock::new());
        let limits = CallPassesConfig {
            maximum_per_session: BoundedU32::new(per_session).expect("bound"),
            maximum_live: BoundedU32::new(live).expect("bound"),
        };
        (clock.clone(), PassTable::new(limits, clock))
    }

    fn grant(clock: &ManualClock, session: &str, seconds: u64) -> PassGrant {
        PassGrant {
            holder: PassHolder::Person {
                session: SessionKey::of_cookie(session),
                kind: "citizen".to_owned(),
            },
            function: "renew".to_owned(),
            modules: vec!["breg".to_owned()],
            call_id: "call-1".to_owned(),
            deadline: clock.now() + Duration::from_secs(seconds),
        }
    }

    #[test]
    fn a_pass_is_the_prefix_and_43_base64url_characters_and_prints_nothing() {
        let (clock, table) = table(16, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        let value = pass.expose();
        assert_eq!(value.len(), 47);
        assert!(value.starts_with("rcp_"));
        assert!(well_formed_pass(value));
        assert_eq!(format!("{pass:?}"), "Pass(..)");
        assert!(!format!("{table:?}").contains(&value[4..]));
        let other = table.mint(grant(&clock, "a", 10)).expect("minted");
        assert_ne!(other.expose(), value);
    }

    #[test]
    fn the_table_holds_only_the_digest_of_a_pass() {
        let (clock, table) = table(16, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        let inner = table.inner();
        assert!(inner.grants.contains_key(&digest(pass.expose())));
        // Neither the pass nor its random part appears in what the table
        // holds, keys and grants alike.
        let held = format!("{:?} {:?}", inner.grants, inner.per_session);
        assert!(!held.contains(pass.expose()), "{held}");
        assert!(
            !held.contains(&pass.expose()[PASS_PREFIX.len()..]),
            "{held}"
        );
    }

    /// Two equal draws are refused, and the pass already live keeps its
    /// grant and its place in the session's count.
    #[test]
    fn a_repeated_draw_leaves_the_live_pass_alone() {
        let (clock, table) = table(2, 4096);
        let value = || Ok(format!("{PASS_PREFIX}{}", "A".repeat(TOKEN_LENGTH)));
        let first = grant(&clock, "a", 10);
        let pass = table.mint_drawn(first.clone(), value).expect("minted");
        let mut other = grant(&clock, "b", 10);
        other.function = "other".to_owned();
        assert!(matches!(
            table.mint_drawn(other, value),
            Err(MintError::Busy)
        ));
        assert_eq!(table.find(pass.expose()), Some(first));
        assert_eq!(table.live(), 1);
        table.mint(grant(&clock, "a", 10)).expect("a second slot");
        assert!(matches!(
            table.mint(grant(&clock, "a", 10)),
            Err(MintError::Busy)
        ));
        assert!(table.mint(grant(&clock, "b", 10)).is_ok());
    }

    #[test]
    fn a_session_that_ends_takes_its_passes_with_it() {
        let (clock, table) = table(16, 4096);
        let a = [
            table.mint(grant(&clock, "a", 10)).expect("minted"),
            table.mint(grant(&clock, "a", 10)).expect("minted"),
        ];
        let b = table.mint(grant(&clock, "b", 10)).expect("minted");
        assert_eq!(table.revoke_session(&SessionKey::of_cookie("a")), 2);
        for pass in &a {
            assert_eq!(table.find(pass.expose()), None);
        }
        assert!(table.find(b.expose()).is_some());
        assert_eq!(table.revoke_session(&SessionKey::of_cookie("a")), 0);
        let c = table.mint(grant(&clock, "c", 10)).expect("minted");
        let kept = SessionKey::of_cookie("c");
        table.retain_sessions(|session| *session == kept);
        assert_eq!(table.find(b.expose()), None);
        assert!(table.find(c.expose()).is_some());
        assert_eq!(table.live(), 1);
    }

    #[test]
    fn a_live_pass_finds_its_grant_and_a_wrong_one_finds_nothing() {
        let (clock, table) = table(16, 4096);
        let minted = grant(&clock, "a", 10);
        let pass = table.mint(minted.clone()).expect("minted");
        assert_eq!(table.find(pass.expose()), Some(minted));
        let mut altered = pass.expose().to_owned();
        altered.replace_range(46.., if altered.ends_with('A') { "B" } else { "A" });
        assert_eq!(table.find(&altered), None);
        assert_eq!(table.find(&pass.expose()[4..]), None);
        assert_eq!(table.find(&format!("Bearer {}", pass.expose())), None);
        assert_eq!(table.find(&format!("{} ", pass.expose())), None);
        assert_eq!(table.find(""), None);
    }

    #[test]
    fn a_pass_stops_at_its_deadline_and_is_reaped() {
        let (clock, table) = table(16, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        clock.advance(Duration::from_millis(9_999));
        assert!(table.find(pass.expose()).is_some());
        clock.advance(Duration::from_millis(1));
        assert_eq!(table.find(pass.expose()), None);
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn a_released_pass_finds_nothing_and_frees_its_slot() {
        let (clock, table) = table(1, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        assert!(matches!(
            table.mint(grant(&clock, "a", 10)),
            Err(MintError::Busy)
        ));
        assert!(table.release(pass.expose()));
        assert!(!table.release(pass.expose()));
        assert_eq!(table.find(pass.expose()), None);
        assert!(table.mint(grant(&clock, "a", 10)).is_ok());
    }

    #[test]
    fn a_pass_past_its_deadline_is_not_released() {
        let (clock, table) = table(16, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        clock.advance(Duration::from_secs(10));
        assert!(!table.release(pass.expose()));
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn a_session_over_its_bound_is_busy_and_others_are_not() {
        let (clock, table) = table(16, 4096);
        let held: Vec<Pass> = (0..16)
            .map(|_| table.mint(grant(&clock, "a", 10)).expect("minted"))
            .collect();
        assert!(matches!(
            table.mint(grant(&clock, "a", 10)),
            Err(MintError::Busy)
        ));
        assert!(table.mint(grant(&clock, "b", 10)).is_ok());
        assert_eq!(table.live(), 17);
        drop(held);
    }

    #[test]
    fn a_full_table_is_busy_until_a_pass_is_released_or_over() {
        let (clock, table) = table(16, 3);
        let first = table.mint(grant(&clock, "a", 5)).expect("minted");
        table.mint(grant(&clock, "b", 10)).expect("minted");
        table.mint(grant(&clock, "c", 10)).expect("minted");
        assert!(matches!(
            table.mint(grant(&clock, "d", 10)),
            Err(MintError::Busy)
        ));
        assert!(table.release(first.expose()));
        let fourth = table.mint(grant(&clock, "d", 10)).expect("minted");
        assert!(matches!(
            table.mint(grant(&clock, "e", 10)),
            Err(MintError::Busy)
        ));
        drop(fourth);
        clock.advance(Duration::from_secs(10));
        assert!(table.mint(grant(&clock, "e", 10)).is_ok());
        assert_eq!(table.live(), 1);
    }

    #[test]
    fn a_grant_reaches_only_its_modules() {
        let (clock, _table) = table(16, 4096);
        let grant = grant(&clock, "a", 10);
        assert!(grant.reaches("breg"));
        assert!(!grant.reaches("documents"));
        assert!(!grant.reaches("bre"));
    }
}
