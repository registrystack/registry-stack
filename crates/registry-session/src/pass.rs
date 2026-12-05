// SPDX-License-Identifier: Apache-2.0

//! Call passes: what a service function holds in place of a product token.
//!
//! When a page calls a function, the check mints a pass and gives it to the
//! function's host instead of the person's token. The host calls a product
//! through the gateway's internal listener with the pass, and the pass door
//! swaps it for the person's token, one declared product at a time, until the
//! pass's deadline. The table holds each pass by its digest, so it never holds
//! a value the host presents, and bounds how many are live per session, per
//! function and in total: a call over a bound is refused at once.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::config::PassesConfig;
use crate::store::{random_token, SessionKey, TOKEN_LENGTH};

/// The prefix every pass starts with, so a pass is recognisable in a leaked
/// log line or a secret scanner's rule. The version leaves room for another
/// shape.
pub const PASS_PREFIX: &str = "rsp1_";

/// The length of a boot id: 8 characters of lower-case base32.
const BOOT_ID_LENGTH: usize = 8;

/// The length of a pass: `rsp1_<bootId>_<secret>`, with a base64url encoding
/// of 32 random bytes as the secret.
pub const PASS_LENGTH: usize = PASS_PREFIX.len() + BOOT_ID_LENGTH + 1 + TOKEN_LENGTH;

/// The lower-case base32 alphabet of RFC 4648.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The id the service draws at start and writes into every pass it mints,
/// so a pass from before a restart is told apart from one that ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootId([u8; BOOT_ID_LENGTH]);

impl BootId {
    /// A boot id of 40 random bits.
    pub fn random() -> Result<Self, registry_platform_crypto::RandomTokenError> {
        let drawn = random_token()?;
        let mut id = [0u8; BOOT_ID_LENGTH];
        // Each base64url character carries 6 random bits; 5 of them pick a
        // base32 character.
        for (slot, byte) in id.iter_mut().zip(drawn.bytes()) {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                _ => 63,
            };
            *slot = BASE32[usize::from(value & 31)];
        }
        Ok(Self(id))
    }

    /// The boot id `value` spells, if it is one.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let bytes: [u8; BOOT_ID_LENGTH] = value.as_bytes().try_into().ok()?;
        bytes
            .iter()
            .all(|byte| BASE32.contains(byte))
            .then_some(Self(bytes))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("base32 is ASCII")
    }
}

/// Whether `value` has the shape of a pass this service issues, under any
/// boot id.
#[must_use]
pub fn well_formed_pass(value: &str) -> bool {
    boot_of(value).is_some()
}

/// The boot id of a pass of the right shape.
fn boot_of(value: &str) -> Option<BootId> {
    let rest = value.strip_prefix(PASS_PREFIX)?;
    if value.len() != PASS_LENGTH || rest.as_bytes()[BOOT_ID_LENGTH] != b'_' {
        return None;
    }
    let secret = &rest[BOOT_ID_LENGTH + 1..];
    secret
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        .then_some(())?;
    BootId::parse(&rest[..BOOT_ID_LENGTH])
}

/// What a presented pass is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Lookup {
    /// A live pass, with its grant.
    Live(PassGrant),
    /// A pass of this boot that is unknown, given back or past its deadline.
    Ended,
    /// A pass of this boot whose session ended before its deadline.
    SessionEnded,
    /// A pass of the right shape minted before a restart.
    OtherBoot,
    /// Not a pass.
    NotAPass,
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

/// A product a pass reaches as the caller, and the module that reaches it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassProduct {
    /// The product's name, as the host's path names it.
    pub product: String,
    /// The id of the module the product is reached through.
    pub module: String,
}

/// What one pass allows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassGrant {
    pub holder: PassHolder,
    /// The function the pass was minted for.
    pub function: String,
    /// The products the pass may reach as the caller, each with its module:
    /// those the function declares whose module admits the holder's sign-in
    /// kind.
    pub as_caller: Vec<PassProduct>,
    /// The call the pass belongs to, as the function's host was told it.
    pub call_id: String,
    /// When the pass stops working.
    pub deadline: Instant,
}

impl PassGrant {
    /// The module through which the pass reaches the product `product` as
    /// the caller, if it may reach that product.
    #[must_use]
    pub fn module_of(&self, product: &str) -> Option<&str> {
        self.as_caller
            .iter()
            .find(|pair| pair.product == product)
            .map(|pair| pair.module.as_str())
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
    boot: BootId,
    maximum_per_session: usize,
    maximum_per_function: usize,
    maximum_live: usize,
    inner: Mutex<Inner>,
}

/// A pass the table holds: its grant, and whether its session has ended.
/// A pass of an ended session stays until its deadline, so the door can say
/// why it no longer works.
#[derive(Debug)]
struct Held {
    grant: PassGrant,
    session_ended: bool,
}

#[derive(Default)]
struct Inner {
    grants: HashMap<[u8; 32], Held>,
    /// The digests of each session's live passes.
    per_session: HashMap<SessionKey, Vec<[u8; 32]>>,
}

impl Inner {
    fn remove(&mut self, key: &[u8; 32]) -> Option<Held> {
        let held = self.grants.remove(key)?;
        let session = held.grant.session();
        if let Some(keys) = self.per_session.get_mut(&session) {
            keys.retain(|held| held != key);
            if keys.is_empty() {
                self.per_session.remove(&session);
            }
        }
        Some(held)
    }

    /// End every pass of `session`; how many there were. They hold no slot
    /// of the session and stay until their deadline.
    fn end_session(&mut self, session: &SessionKey) -> usize {
        let keys = self.per_session.remove(session).unwrap_or_default();
        for key in &keys {
            if let Some(held) = self.grants.get_mut(key) {
                held.session_ended = true;
            }
        }
        keys.len()
    }

    fn reap(&mut self, now: Instant) {
        let over: Vec<[u8; 32]> = self
            .grants
            .iter()
            .filter(|(_, held)| held.grant.deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in over {
            self.remove(&key);
        }
    }

    /// Whether the table, the session or the function holds as many passes
    /// as it may. A pass whose session ended keeps its slot until its
    /// deadline, as its host may still be running.
    fn full(&self, session: SessionKey, function: &str, bounds: [usize; 3]) -> bool {
        let [per_session, per_function, live] = bounds;
        self.grants.len() >= live
            || self.per_session.get(&session).map_or(0, Vec::len) >= per_session
            || self
                .grants
                .values()
                .filter(|held| held.grant.function == function)
                .count()
                >= per_function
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
    pub fn new(limits: PassesConfig, clock: Arc<dyn Clock>, boot: BootId) -> Self {
        Self {
            clock,
            boot,
            maximum_per_session: limits.per_session.get() as usize,
            maximum_per_function: limits.per_function.get() as usize,
            maximum_live: limits.total.get() as usize,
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
        self.mint_drawn(grant, random_token)
    }

    /// [`PassTable::mint`] with the pass's secret drawn by `draw`.
    fn mint_drawn(
        &self,
        grant: PassGrant,
        draw: impl FnOnce() -> Result<String, registry_platform_crypto::RandomTokenError>,
    ) -> Result<Pass, MintError> {
        let session = grant.session();
        let bounds = [
            self.maximum_per_session,
            self.maximum_per_function,
            self.maximum_live,
        ];
        let mut inner = self.inner();
        if inner.full(session, &grant.function, bounds) {
            inner.reap(self.clock.now());
            if inner.full(session, &grant.function, bounds) {
                return Err(MintError::Busy);
            }
        }
        let secret = Zeroizing::new(draw()?);
        let pass = Zeroizing::new(format!(
            "{PASS_PREFIX}{}_{}",
            self.boot.as_str(),
            secret.as_str()
        ));
        let key = digest(&pass);
        if inner.grants.contains_key(&key) {
            // Two equal draws of 256 random bits: the source is broken. The
            // live pass keeps its grant.
            return Err(MintError::Busy);
        }
        inner.grants.insert(
            key,
            Held {
                grant,
                session_ended: false,
            },
        );
        inner.per_session.entry(session).or_default().push(key);
        Ok(Pass(pass))
    }

    /// End every pass of a session that has ended; how many there were.
    pub fn revoke_session(&self, session: &SessionKey) -> usize {
        self.inner().end_session(session)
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
            inner.end_session(session);
        }
    }

    /// What `pass` is. One past its deadline is removed.
    #[must_use]
    pub fn lookup(&self, pass: &str) -> Lookup {
        let Some(boot) = boot_of(pass) else {
            return Lookup::NotAPass;
        };
        if boot != self.boot {
            return Lookup::OtherBoot;
        }
        let key = digest(pass);
        let now = self.clock.now();
        let mut inner = self.inner();
        let Some(held) = inner.grants.get(&key) else {
            return Lookup::Ended;
        };
        if held.grant.deadline <= now {
            inner.remove(&key);
            return Lookup::Ended;
        }
        if held.session_ended {
            return Lookup::SessionEnded;
        }
        Lookup::Live(held.grant.clone())
    }

    /// The grant of a live pass, if `pass` is one.
    #[must_use]
    pub fn find(&self, pass: &str) -> Option<PassGrant> {
        match self.lookup(pass) {
            Lookup::Live(grant) => Some(grant),
            _ => None,
        }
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
            .is_some_and(|held| held.grant.deadline > now && !held.session_ended)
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

    const BOOT: &str = "abcdefg2";

    fn table(per_session: u32, live: u32) -> (Arc<ManualClock>, PassTable) {
        capped(per_session, 64, live)
    }

    fn capped(per_session: u32, per_function: u32, total: u32) -> (Arc<ManualClock>, PassTable) {
        let clock = Arc::new(ManualClock::new());
        let limits = PassesConfig {
            per_session: BoundedU32::new(per_session).expect("bound"),
            per_function: BoundedU32::new(per_function).expect("bound"),
            total: BoundedU32::new(total).expect("bound"),
        };
        let boot = BootId::parse(BOOT).expect("a boot id");
        (clock.clone(), PassTable::new(limits, clock, boot))
    }

    fn grant(clock: &ManualClock, session: &str, seconds: u64) -> PassGrant {
        PassGrant {
            holder: PassHolder::Person {
                session: SessionKey::of_cookie(session),
                kind: "citizen".to_owned(),
            },
            function: "renew".to_owned(),
            as_caller: vec![PassProduct {
                product: "permits".to_owned(),
                module: "breg".to_owned(),
            }],
            call_id: "call-1".to_owned(),
            deadline: clock.now() + Duration::from_secs(seconds),
        }
    }

    #[test]
    fn a_pass_is_the_prefix_the_boot_id_and_43_base64url_characters_and_prints_nothing() {
        let (clock, table) = table(16, 4096);
        let pass = table.mint(grant(&clock, "a", 10)).expect("minted");
        let value = pass.expose();
        assert_eq!(value.len(), 57);
        assert!(value.starts_with("rsp1_abcdefg2_"), "{value}");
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
        let value = || Ok("A".repeat(TOKEN_LENGTH));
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
        assert_eq!(table.lookup(b.expose()), Lookup::SessionEnded);
        assert!(table.find(c.expose()).is_some());
        // The passes of ended sessions hold no slot of their session.
        for _ in 0..16 {
            table.mint(grant(&clock, "a", 10)).expect("a free slot");
        }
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
    fn a_function_over_its_bound_is_busy_and_other_functions_are_not() {
        let (clock, table) = capped(16, 2, 1024);
        let held: Vec<Pass> = ["a", "b"]
            .iter()
            .map(|session| table.mint(grant(&clock, session, 10)).expect("minted"))
            .collect();
        assert!(matches!(
            table.mint(grant(&clock, "c", 10)),
            Err(MintError::Busy)
        ));
        let mut other = grant(&clock, "c", 10);
        other.function = "apply".to_owned();
        assert!(table.mint(other).is_ok());
        // A released pass frees its function's slot.
        assert!(table.release(held[0].expose()));
        assert!(table.mint(grant(&clock, "c", 10)).is_ok());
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
    fn a_pass_has_one_shape() {
        let secret = "A".repeat(43);
        assert!(well_formed_pass(&format!("rsp1_abcdefg2_{secret}")));
        assert!(well_formed_pass(&format!("rsp1_zzzzzzzz_{secret}")));
        for value in [
            format!("rcp_{secret}"),
            format!("rsp2_abcdefg2_{secret}"),
            format!("rsp1_abcdefg1_{secret}"),
            format!("rsp1_ABCDEFG2_{secret}"),
            format!("rsp1_abcdefg_{secret}"),
            format!("rsp1_abcdefg2_{}", "A".repeat(42)),
            format!("rsp1_abcdefg2_{}=", "A".repeat(42)),
            format!("rsp1_abcdefg2-{secret}"),
            format!(" rsp1_abcdefg2_{secret}"),
        ] {
            assert!(!well_formed_pass(&value), "{value}");
        }
    }

    #[test]
    fn a_boot_id_is_eight_lower_case_base32_characters_drawn_at_random() {
        let first = BootId::random().expect("random");
        let second = BootId::random().expect("random");
        for boot in [&first, &second] {
            assert_eq!(boot.as_str().len(), 8);
            assert!(boot
                .as_str()
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7')));
            assert_eq!(BootId::parse(boot.as_str()), Some(*boot));
        }
        assert_ne!(first, second);
        for refused in ["abcdefg", "abcdefg23", "abcdefg1", "ABCDEFG2"] {
            assert_eq!(BootId::parse(refused), None, "{refused}");
        }
    }

    /// A pass of this boot that is unknown, given back, past its deadline,
    /// or of a session that ended reads as such; one of another boot as
    /// from before a restart.
    #[test]
    fn a_looked_up_pass_says_why_it_does_not_work() {
        let (clock, table) = table(16, 4096);
        let live = table.mint(grant(&clock, "a", 10)).expect("minted");
        let released = table.mint(grant(&clock, "a", 10)).expect("minted");
        let late = table.mint(grant(&clock, "a", 5)).expect("minted");
        let ended = table.mint(grant(&clock, "b", 10)).expect("minted");
        assert!(table.release(released.expose()));
        table.revoke_session(&SessionKey::of_cookie("b"));
        clock.advance(Duration::from_secs(5));
        let secret = "A".repeat(43);
        assert!(matches!(table.lookup(live.expose()), Lookup::Live(_)));
        assert_eq!(table.lookup(released.expose()), Lookup::Ended);
        assert_eq!(table.lookup(late.expose()), Lookup::Ended);
        assert_eq!(table.lookup(ended.expose()), Lookup::SessionEnded);
        assert_eq!(table.find(ended.expose()), None);
        assert_eq!(
            table.lookup(&format!("rsp1_{BOOT}_{secret}")),
            Lookup::Ended
        );
        assert_eq!(
            table.lookup(&format!("rsp1_zzzzzzzz_{secret}")),
            Lookup::OtherBoot
        );
        assert_eq!(table.lookup(&format!("rcp_{secret}")), Lookup::NotAPass);
        // A pass of an ended session leaves when its deadline passes.
        clock.advance(Duration::from_secs(5));
        assert_eq!(table.lookup(ended.expose()), Lookup::Ended);
    }

    #[test]
    fn a_grant_reaches_only_its_products_each_through_its_module() {
        let (clock, _table) = table(16, 4096);
        let grant = grant(&clock, "a", 10);
        assert_eq!(grant.module_of("permits"), Some("breg"));
        // A module id is not a product, nor is a part of a product's name.
        for other in ["breg", "documents", "permit", "permits/", ""] {
            assert_eq!(grant.module_of(other), None, "{other}");
        }
    }
}
