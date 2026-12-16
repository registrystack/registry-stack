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
//!
//! A pass that stops working, given back, of a session that ended, or past
//! its deadline while its streaming call still runs, stays known, counting the
//! swaps still presented with it. Its call ends once, when the table lets it
//! go: when the host has given the pass back and its deadline has passed,
//! when the call's bound passes with no release, or when the service stops.
//! Each end is handed to the table's end sink as an [`EndedPass`].

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use registry_platform_oidc::call_context::{ActingForContext, CallContextCallerKind};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::config::PassesConfig;
use crate::store::{random_token, SessionKey, TOKEN_LENGTH};

mod service_rate;
use service_rate::ServiceCharge;
pub(crate) use service_rate::ServiceChargeError;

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
    Live(Arc<PassGrant>),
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
#[derive(Clone, Eq, PartialEq)]
pub enum PassHolder {
    /// A person signed in through a page of the service: the pass reaches
    /// what their session reaches, while the session lives.
    Person {
        /// The session the pass was minted for.
        session: SessionKey,
        /// The session's sign-in kind.
        kind: String,
        /// The person's pseudonym in the audit journal, so the pass's end
        /// names them after their session is gone.
        principal: String,
        /// The acting-for party snapshotted from the live session at admission,
        /// kept on the pass until it ends regardless of later session changes.
        acting_for: Option<ActingForContext>,
    },
    /// A bearer verified for this function's machine door.
    Service {
        /// The keyed audit pseudonym of the admitted client, for the audit
        /// journal only.
        client: String,
        /// The verified client identifier admitted at the machine door,
        /// distinct from the keyed audit pseudonym in `client`.
        client_id: String,
        /// The role named in the function's caller declaration.
        role: Option<String>,
        /// Coordinator's validated run fields.
        run: Option<RunCorrelation>,
    },
    /// An unsigned visitor. Only the exact function's service authority
    /// and declaration apply.
    Public { declaration: String },
    /// A webhook delivery the webhook door verified. It reaches only the
    /// function's service authority.
    Webhook {
        /// The delivery's event id: the provider's `webhook-id`, or under
        /// `path-token`, the call id.
        event: String,
    },
}

impl fmt::Debug for PassHolder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::Person { .. } => "Person",
            Self::Service { .. } => "Service",
            Self::Public { .. } => "Public",
            Self::Webhook { .. } => "Webhook",
        };
        formatter.debug_struct(variant).finish_non_exhaustive()
    }
}

impl PassHolder {
    pub(crate) fn is_public(&self) -> bool {
        matches!(self, Self::Public { .. })
    }

    /// The verified caller kind of a non-public pass holder.
    ///
    /// Public passes stay outside the per-call context path and return `None`.
    #[must_use]
    pub const fn caller_kind(&self) -> Option<CallContextCallerKind> {
        match self {
            Self::Person { .. } => Some(CallContextCallerKind::Person),
            Self::Service { .. } | Self::Webhook { .. } => Some(CallContextCallerKind::Service),
            Self::Public { .. } => None,
        }
    }
}

/// Coordinator run fields carried through the pass's end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunCorrelation {
    pub id: String,
    pub step: String,
    pub attempt: u32,
}

/// A product a pass reaches as the caller, and the module that reaches it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassProduct {
    /// The product's name, as the host's path names it.
    pub product: String,
    /// The id of the module the product is reached through.
    pub module: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassService {
    pub role: String,
    pub products: Vec<PassProduct>,
}

impl PassService {
    pub(crate) fn declared(function: &crate::config::FunctionConfig) -> Option<Self> {
        let declared = function.as_service.as_ref()?;
        Some(Self {
            role: declared.role.as_str().to_owned(),
            products: declared
                .products
                .iter()
                .map(|pair| PassProduct {
                    product: pair.product.as_str().to_owned(),
                    module: pair.module.as_str().to_owned(),
                })
                .collect(),
        })
    }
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
    pub as_service: Option<PassService>,
    /// The call the pass belongs to, as the function's host was told it.
    pub call_id: String,
    /// When the pass stops working.
    pub deadline: Instant,
    /// When Session stops waiting for the host's release: the deadline, or
    /// for a streaming function two seconds after `maximumSeconds`.
    pub bound: Instant,
}

/// The seconds Session waits past a stream's `maximumSeconds` for the host's
/// release, as the gateway waits past the host's own clocks.
const RELEASE_MARGIN: Duration = Duration::from_secs(2);

/// The times of one call, each from the instant Session admits it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CallTimes {
    /// When the answer's first byte is due: `timeoutSeconds` after admission.
    pub first_byte: Instant,
    /// When the pass stops working: at the first byte's time, or at
    /// `maximumSeconds` for a stream with `productCalls`.
    pub deadline: Instant,
    /// When Session stops waiting for the host's release.
    pub bound: Instant,
}

impl CallTimes {
    /// The times of a call to `function` admitted at `admitted`.
    pub(crate) fn of(function: &crate::config::FunctionConfig, admitted: Instant) -> Self {
        let first_byte = admitted + Duration::from_secs(u64::from(function.timeout_seconds.get()));
        let Some(stream) = function.stream else {
            return Self {
                first_byte,
                deadline: first_byte,
                bound: first_byte,
            };
        };
        let maximum = admitted + Duration::from_secs(u64::from(stream.maximum_seconds.get()));
        Self {
            first_byte,
            // With `productCalls` the pass works for the whole stream.
            deadline: if stream.product_calls {
                maximum
            } else {
                first_byte
            },
            bound: maximum + RELEASE_MARGIN,
        }
    }

    /// The same times, none of them later than `until`.
    pub(crate) fn capped(self, until: Instant) -> Self {
        Self {
            first_byte: self.first_byte.min(until),
            deadline: self.deadline.min(until),
            bound: self.bound.min(until),
        }
    }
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

    pub(crate) fn service_module_of(&self, product: &str) -> Option<&str> {
        self.as_service
            .as_ref()?
            .products
            .iter()
            .find(|pair| pair.product == product)
            .map(|pair| pair.module.as_str())
    }

    fn products(&self) -> impl Iterator<Item = &PassProduct> {
        self.as_caller
            .iter()
            .chain(self.as_service.iter().flat_map(|service| &service.products))
    }

    fn session(&self) -> Option<SessionKey> {
        match &self.holder {
            PassHolder::Person { session, .. } => Some(*session),
            PassHolder::Service { .. } | PassHolder::Public { .. } | PassHolder::Webhook { .. } => {
                None
            }
        }
    }
}

/// How Session learned a call was over: the first of these to happen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    /// The host gave it back.
    Released,
    /// The call's bound passed and the host never gave it back.
    Deadline,
    /// Its session ended while it was live.
    SessionEnded,
    /// The service stopped while it was live.
    Stopped,
}

impl Ended {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Released => "released",
            Self::Deadline => "deadline",
            Self::SessionEnded => "session-ended",
            Self::Stopped => "stopped",
        }
    }
}

/// How many swaps were presented with a pass for one module: those that got
/// the token, and those refused, after the pass stopped working included.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SwapCounts {
    pub ok: u32,
    pub refused: u32,
}

/// A pass the table let go, with what its end record names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndedPass {
    pub function: String,
    pub call_id: String,
    /// The authenticated holder, identified for the journal.
    pub holder: PassHolder,
    pub ended: Ended,
    /// Each module the pass reached as the caller, once, in the grant's
    /// order, with its swaps.
    pub swaps: Vec<(String, SwapCounts)>,
    /// The status the function answered, as the release sent it.
    pub status: Option<u16>,
    /// The bundle digest the release sent.
    pub bundle_digest: Option<String>,
    pub product_refused: bool,
    /// How the answer ended, as the release sent it.
    pub answer_ended: Option<AnswerEnded>,
}

/// How a function's answer ended, as the host's release names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnswerEnded {
    /// The function ended its answer itself.
    Completed,
    /// The first-byte clock ended it, or the one deadline of a function
    /// that does not stream.
    Timeout,
    /// The idle clock cut the stream.
    Idle,
    /// The total clock cut the stream.
    Max,
    /// The caller's connection closed first.
    CallerGone,
    /// The body failed after the status line was sent.
    Failed,
}

impl AnswerEnded {
    /// The value a release may send, in the closed list it is read from.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "completed" => Self::Completed,
            "timeout" => Self::Timeout,
            "idle" => Self::Idle,
            "max" => Self::Max,
            "caller-gone" => Self::CallerGone,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Timeout => "timeout",
            Self::Idle => "idle",
            Self::Max => "max",
            Self::CallerGone => "caller-gone",
            Self::Failed => "failed",
        }
    }
}

/// What the host sent with a release, for the pass's end record only.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Release {
    pub status: Option<u16>,
    pub bundle_digest: Option<String>,
    pub product_refused: bool,
    pub answer_ended: Option<AnswerEnded>,
}

/// Where the table hands each pass it lets go.
pub type EndSink = Box<dyn Fn(EndedPass) + Send + Sync>;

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
    service_rate: Option<registry_platform_ratelimit::token_bucket::TokenBucketLimiter>,
    clock: Arc<dyn Clock>,
    boot: BootId,
    maximum_per_session: usize,
    maximum_per_function: usize,
    maximum_live: usize,
    inner: Mutex<Inner>,
    /// Where each pass the table lets go is handed.
    ends: OnceLock<EndSink>,
}

/// Whether a held pass still works, and if not, why it stopped.
#[derive(Debug)]
enum State {
    /// A machine admission is being audited. It holds capacity and never ends
    /// in the journal until its admission is recorded.
    Pending,
    Live,
    /// Its session ended. Until its host gives it back it keeps its slot,
    /// as its host may still be running. Given back, it holds none, and its
    /// end still names the session's end.
    SessionEnded {
        released: bool,
    },
    /// Its host gave it back. It holds no slot.
    Released(Release),
}

impl State {
    /// Whether the host gave the pass back.
    fn released(&self) -> bool {
        matches!(
            self,
            Self::Released(_) | Self::SessionEnded { released: true }
        )
    }
}

/// A pass the table holds: its grant, whether it still works, and the swaps
/// presented with it, one count per product of the grant. A pass that
/// stopped working stays until the table lets its call go, so the door can
/// say why and its end counts the swaps still presented.
#[derive(Debug)]
struct Held {
    grant: Arc<PassGrant>,
    state: State,
    swaps: Vec<SwapCounts>,
    service_charge: ServiceCharge,
}

impl Held {
    /// Whether the table lets the call go at `now`: once it was given back
    /// and its pass's deadline passed, or once its bound passed.
    fn over(&self, now: Instant) -> bool {
        if self.state.released() {
            self.grant.deadline <= now
        } else {
            self.grant.bound <= now
        }
    }

    fn count(&mut self, product: &str, ok: bool) {
        let Some(index) = self
            .grant
            .products()
            .position(|pair| pair.product == product)
        else {
            return;
        };
        let counts = &mut self.swaps[index];
        let count = if ok {
            &mut counts.ok
        } else {
            &mut counts.refused
        };
        *count = count.saturating_add(1);
    }

    /// The end record of a pass let go, which ended as `if_live` if it was
    /// still working.
    fn ended(self, if_live: Ended) -> EndedPass {
        let (ended, release) = match self.state {
            State::Pending => unreachable!("only an admitted pass can end"),
            State::Live => (if_live, Release::default()),
            State::SessionEnded { .. } => (Ended::SessionEnded, Release::default()),
            State::Released(release) => (Ended::Released, release),
        };
        let mut swaps: Vec<(String, SwapCounts)> = Vec::new();
        for (pair, counts) in self.grant.products().zip(self.swaps) {
            match swaps.iter_mut().find(|(module, _)| *module == pair.module) {
                Some((_, total)) => {
                    total.ok = total.ok.saturating_add(counts.ok);
                    total.refused = total.refused.saturating_add(counts.refused);
                }
                None => swaps.push((pair.module.clone(), counts)),
            }
        }
        let grant = Arc::unwrap_or_clone(self.grant);
        EndedPass {
            function: grant.function,
            call_id: grant.call_id,
            holder: grant.holder,
            ended,
            swaps,
            status: release.status,
            bundle_digest: release.bundle_digest,
            product_refused: release.product_refused,
            answer_ended: release.answer_ended,
        }
    }
}

#[derive(Default)]
struct Inner {
    grants: HashMap<[u8; 32], Held>,
    /// The digests of each session's live passes.
    per_session: HashMap<SessionKey, Vec<[u8; 32]>>,
    /// How many of the held passes were given back.
    released: usize,
}

impl Inner {
    fn remove(&mut self, key: &[u8; 32]) -> Option<Held> {
        let held = self.grants.remove(key)?;
        if held.state.released() {
            self.released -= 1;
        }
        if let Some(session) = held.grant.session() {
            if let Some(keys) = self.per_session.get_mut(&session) {
                keys.retain(|held| held != key);
                if keys.is_empty() {
                    self.per_session.remove(&session);
                }
            }
        }
        Some(held)
    }

    /// Let a pass go, ending it as `if_live` if it still worked.
    fn end(&mut self, key: &[u8; 32], if_live: Ended) -> Option<EndedPass> {
        if matches!(self.grants.get(key)?.state, State::Pending) {
            return None;
        }
        self.remove(key).map(|held| held.ended(if_live))
    }

    /// End every pass of `session`; how many there were. They hold no slot
    /// of the session and stay until the table lets their call go.
    fn end_session(&mut self, session: &SessionKey) -> usize {
        let keys = self.per_session.remove(session).unwrap_or_default();
        for key in &keys {
            if let Some(held) = self.grants.get_mut(key) {
                held.state = State::SessionEnded { released: false };
            }
        }
        keys.len()
    }

    /// Let go every call that is over.
    fn reap(&mut self, now: Instant) -> Vec<EndedPass> {
        let over: Vec<[u8; 32]> = self
            .grants
            .iter()
            .filter(|(_, held)| held.over(now))
            .map(|(key, _)| *key)
            .collect();
        over.iter()
            .filter_map(|key| self.end(key, Ended::Deadline))
            .collect()
    }

    /// Whether the table, the session or the function holds as many passes
    /// as it may. A pass whose session ended keeps its slot until it is let
    /// go or given back, as its host may still be running; a pass given back
    /// holds none.
    fn full(&self, session: Option<SessionKey>, function: &str, bounds: [usize; 3]) -> bool {
        let [per_session, per_function, live] = bounds;
        self.grants.len() - self.released >= live
            || session
                .and_then(|session| self.per_session.get(&session))
                .map_or(0, Vec::len)
                >= per_session
            || self
                .grants
                .values()
                .filter(|held| held.grant.function == function && !held.state.released())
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
            service_rate: None,
            clock,
            boot,
            maximum_per_session: limits.per_session.get() as usize,
            maximum_per_function: limits.per_function.get() as usize,
            maximum_live: limits.total.get() as usize,
            inner: Mutex::new(Inner::default()),
            ends: OnceLock::new(),
        }
    }

    /// Hand each pass the table lets go to `sink`. Only the first sink set
    /// is kept.
    pub fn on_end(&self, sink: EndSink) {
        if self.ends.set(sink).is_err() {
            tracing::error!("a second end sink was refused: the call pass table keeps its first");
        }
    }

    /// Hand `ended` to the end sink, outside the table's lock.
    fn emit(&self, ended: Vec<EndedPass>) {
        if ended.is_empty() {
            return;
        }
        match self.ends.get() {
            Some(sink) => ended.into_iter().for_each(sink),
            None => tracing::warn!(
                count = ended.len(),
                "call passes ended with no journal to record their end"
            ),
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
        self.mint_drawn(grant, State::Live, random_token)
    }

    /// Hold capacity for a machine admission until its audit is written.
    pub(crate) fn reserve_machine(&self, grant: PassGrant) -> Result<Pass, MintError> {
        self.mint_drawn(grant, State::Pending, random_token)
    }

    /// [`PassTable::mint`] with the pass's secret drawn by `draw`.
    fn mint_drawn(
        &self,
        grant: PassGrant,
        state: State,
        draw: impl FnOnce() -> Result<String, registry_platform_crypto::RandomTokenError>,
    ) -> Result<Pass, MintError> {
        let session = grant.session();
        let bounds = [
            self.maximum_per_session,
            self.maximum_per_function,
            self.maximum_live,
        ];
        let mut inner = self.inner();
        let mut reaped = Vec::new();
        if inner.full(session, &grant.function, bounds) {
            reaped = inner.reap(self.clock.now());
        }
        let minted = if inner.full(session, &grant.function, bounds) {
            Err(MintError::Busy)
        } else {
            Self::insert_drawn(&mut inner, &self.boot, grant, state, draw)
        };
        drop(inner);
        self.emit(reaped);
        minted
    }

    fn insert_drawn(
        inner: &mut Inner,
        boot: &BootId,
        grant: PassGrant,
        state: State,
        draw: impl FnOnce() -> Result<String, registry_platform_crypto::RandomTokenError>,
    ) -> Result<Pass, MintError> {
        let session = grant.session();
        let secret = Zeroizing::new(draw()?);
        let pass = Zeroizing::new(format!(
            "{PASS_PREFIX}{}_{}",
            boot.as_str(),
            secret.as_str()
        ));
        let key = digest(&pass);
        if inner.grants.contains_key(&key) {
            // Two equal draws of 256 random bits: the source is broken. The
            // live pass keeps its grant.
            return Err(MintError::Busy);
        }
        let swaps = vec![SwapCounts::default(); grant.products().count()];
        inner.grants.insert(
            key,
            Held {
                grant: Arc::new(grant),
                state,
                swaps,
                service_charge: ServiceCharge::new(),
            },
        );
        if let Some(session) = session {
            inner.per_session.entry(session).or_default().push(key);
        }
        Ok(Pass(pass))
    }

    /// End every pass of a session that has ended; how many there were.
    pub fn revoke_session(&self, session: &SessionKey) -> usize {
        self.inner().end_session(session)
    }

    /// The sessions the table holds live passes for.
    #[must_use]
    pub fn sessions(&self) -> Vec<SessionKey> {
        self.inner().per_session.keys().copied().collect()
    }

    /// What `pass` is. One whose call is over is let go.
    #[must_use]
    pub fn lookup(&self, pass: &str) -> Lookup {
        self.lookup_counting(pass, None)
    }

    /// Identify the logging policy without renewing or reaping the pass.
    pub(crate) fn public_holder(&self, pass: &str) -> Option<bool> {
        self.inner()
            .grants
            .get(&digest(pass))
            .map(|held| held.grant.holder.is_public())
    }

    /// [`PassTable::lookup`] for a swap to `product`: a pass the table still
    /// knows that no longer works counts the swap as refused.
    #[must_use]
    pub fn lookup_swap(&self, pass: &str, product: &str) -> Lookup {
        self.lookup_counting(pass, Some(product))
    }

    fn lookup_counting(&self, pass: &str, product: Option<&str>) -> Lookup {
        let Some(boot) = boot_of(pass) else {
            return Lookup::NotAPass;
        };
        if boot != self.boot {
            return Lookup::OtherBoot;
        }
        let key = digest(pass);
        let now = self.clock.now();
        let mut inner = self.inner();
        let Some(held) = inner.grants.get_mut(&key) else {
            return Lookup::Ended;
        };
        let live = matches!(held.state, State::Live) && held.grant.deadline > now;
        if !live {
            if let Some(product) = product {
                held.count(product, false);
            }
        }
        if held.over(now) {
            let ended = inner.end(&key, Ended::Deadline);
            drop(inner);
            self.emit(ended.into_iter().collect());
            return Lookup::Ended;
        }
        // Past its deadline, a held call's pass no longer works.
        if held.grant.deadline <= now {
            return Lookup::Ended;
        }
        match &held.state {
            State::Live => Lookup::Live(held.grant.clone()),
            State::SessionEnded { .. } => Lookup::SessionEnded,
            State::Pending | State::Released(_) => Lookup::Ended,
        }
    }

    /// Count a swap presented with `pass` to `product`, which got the token
    /// when `ok`. A pass the table no longer knows counts nothing.
    pub fn count_swap(&self, pass: &str, product: &str, ok: bool) {
        if let Some(held) = self.inner().grants.get_mut(&digest(pass)) {
            held.count(product, ok);
        }
    }

    /// The grant of a live pass, if `pass` is one.
    #[must_use]
    pub fn find(&self, pass: &str) -> Option<PassGrant> {
        match self.lookup(pass) {
            Lookup::Live(grant) => Some(Arc::unwrap_or_clone(grant)),
            _ => None,
        }
    }

    /// Give back a pass before its deadline. Whether a live pass was
    /// released.
    pub fn release(&self, pass: &str) -> bool {
        self.release_with(pass, Release::default())
    }

    /// [`PassTable::release`], keeping what the host sent for the pass's end
    /// record. The pass frees its slots at once and stays known until its
    /// deadline, unless its deadline has passed, or as many given-back passes
    /// are held as live ones may be: then it ends at once. A pass of a
    /// session that ended is freed the same way, and its end keeps naming
    /// the session's end without what the host sent.
    pub fn release_with(&self, pass: &str, release: Release) -> bool {
        if !well_formed_pass(pass) {
            return false;
        }
        let key = digest(pass);
        let now = self.clock.now();
        let mut inner = self.inner();
        let Some(held) = inner.grants.get_mut(&key) else {
            return false;
        };
        if held.over(now) {
            let ended = inner.end(&key, Ended::Deadline);
            drop(inner);
            self.emit(ended.into_iter().collect());
            return false;
        }
        match held.state {
            State::Live => held.state = State::Released(release),
            State::SessionEnded { released: false } => {
                held.state = State::SessionEnded { released: true };
            }
            _ => return false,
        }
        let session = held.grant.session();
        let public = held.grant.holder.is_public();
        let past_deadline = held.grant.deadline <= now;
        inner.released += 1;
        if let Some(session) = session {
            if let Some(keys) = inner.per_session.get_mut(&session) {
                keys.retain(|held| *held != key);
                if keys.is_empty() {
                    inner.per_session.remove(&session);
                }
            }
        }
        if public || past_deadline || inner.released > self.maximum_live {
            let ended = inner.end(&key, Ended::Released);
            drop(inner);
            self.emit(ended.into_iter().collect());
        }
        true
    }

    /// Remove a pass that was never given out, with no end: its call was
    /// never admitted.
    pub fn discard(&self, pass: &str) {
        self.inner().remove(&digest(pass));
    }

    /// Finish an audited admission and publish any reserved pass, with the
    /// milliseconds left until the answer's first byte, due at `first_byte`.
    /// If there is no budget left, end the audited call while still holding
    /// the table lock.
    pub(crate) fn finish_admission(&self, pass: &Pass, first_byte: Instant) -> Option<u128> {
        let key = digest(pass.expose());
        let mut inner = self.inner();
        let held = inner.grants.get_mut(&key)?;
        let remaining = first_byte
            .saturating_duration_since(self.clock.now())
            .as_millis();
        if matches!(held.state, State::Pending) {
            held.state = State::Live;
        }
        if remaining > 0 {
            return Some(remaining);
        }
        let ended = inner.end(&key, Ended::Deadline);
        drop(inner);
        self.emit(ended.into_iter().collect());
        None
    }

    /// Let go every admitted call that is over.
    pub fn reap(&self) {
        let ended = self.inner().reap(self.clock.now());
        self.emit(ended);
    }

    /// Let go every admitted pass as the service stops. Those still working
    /// end as stopped. Their ends are returned to the caller.
    #[must_use]
    pub fn end_all(&self) -> Vec<EndedPass> {
        let now = self.clock.now();
        let mut inner = self.inner();
        let keys: Vec<([u8; 32], bool)> = inner
            .grants
            .iter()
            .map(|(key, held)| (*key, held.over(now)))
            .collect();
        keys.into_iter()
            .filter_map(|(key, over)| {
                inner.end(
                    &key,
                    if over {
                        Ended::Deadline
                    } else {
                        Ended::Stopped
                    },
                )
            })
            .collect()
    }

    /// How many passes the table holds that were not given back, including
    /// any past their deadline that no call has reaped yet.
    #[must_use]
    pub fn live(&self) -> usize {
        let inner = self.inner();
        inner.grants.len() - inner.released
    }
}

#[cfg(test)]
pub(crate) mod tests {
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
                principal: "person-pseudonym".to_owned(),
                acting_for: None,
            },
            function: "renew".to_owned(),
            as_caller: vec![PassProduct {
                product: "permits".to_owned(),
                module: "breg".to_owned(),
            }],
            as_service: None,
            call_id: "call-1".to_owned(),
            deadline: clock.now() + Duration::from_secs(seconds),
            bound: clock.now() + Duration::from_secs(seconds),
        }
    }

    /// A streaming call's grant: its pass works for `seconds`, and the table
    /// holds the call for `bound` seconds unless the host releases it.
    fn stream_grant(clock: &ManualClock, session: &str, seconds: u64, bound: u64) -> PassGrant {
        PassGrant {
            bound: clock.now() + Duration::from_secs(bound),
            ..grant(clock, session, seconds)
        }
    }

    /// A table whose ends land in the returned list.
    fn recorded(
        per_session: u32,
        per_function: u32,
        total: u32,
    ) -> (Arc<ManualClock>, PassTable, Arc<Mutex<Vec<EndedPass>>>) {
        let (clock, table) = capped(per_session, per_function, total);
        let ends = Arc::new(Mutex::new(Vec::new()));
        let captured = ends.clone();
        table.on_end(Box::new(move |ended| captured.lock().unwrap().push(ended)));
        (clock, table, ends)
    }

    /// A page function with a 10 second timeout and `stream`, if any.
    fn stream_function(stream: Option<serde_json::Value>) -> crate::config::FunctionConfig {
        let mut function = serde_json::json!({
            "id": "export",
            "prefix": "/api/functions/export",
            "callers": {"page": {"signIns": ["citizen"]}},
            "timeoutSeconds": 10,
        });
        if let Some(stream) = stream {
            function["stream"] = stream;
        }
        serde_json::from_value(function).expect("a function")
    }

    #[test]
    fn call_times_hold_a_stream_two_seconds_past_its_maximum() {
        let admitted = Instant::now();
        let plain = CallTimes::of(&stream_function(None), admitted);
        let ten = admitted + Duration::from_secs(10);
        assert_eq!(
            plain,
            CallTimes {
                first_byte: ten,
                deadline: ten,
                bound: ten
            }
        );
        let stream = CallTimes::of(
            &stream_function(Some(
                serde_json::json!({"idleSeconds": 5, "maximumSeconds": 300}),
            )),
            admitted,
        );
        assert_eq!(
            stream,
            CallTimes {
                first_byte: ten,
                deadline: ten,
                bound: admitted + Duration::from_secs(302),
            }
        );
        // A Coordinator run caps every time, in order.
        let capped = stream.capped(admitted + Duration::from_secs(4));
        let four = admitted + Duration::from_secs(4);
        assert_eq!(
            capped,
            CallTimes {
                first_byte: four,
                deadline: four,
                bound: four
            }
        );
    }

    /// With `productCalls`, the pass works for the whole stream, while the
    /// first byte stays due at `timeoutSeconds`.
    #[test]
    fn product_calls_pass_lives_to_max_seconds() {
        let admitted = Instant::now();
        let times = CallTimes::of(
            &stream_function(Some(
                serde_json::json!({"maximumSeconds": 300, "productCalls": true}),
            )),
            admitted,
        );
        assert_eq!(
            times,
            CallTimes {
                first_byte: admitted + Duration::from_secs(10),
                deadline: admitted + Duration::from_secs(300),
                bound: admitted + Duration::from_secs(302),
            }
        );
        let without = CallTimes::of(
            &stream_function(Some(
                serde_json::json!({"maximumSeconds": 300, "productCalls": false}),
            )),
            admitted,
        );
        assert_eq!(without.deadline, admitted + Duration::from_secs(10));
    }

    #[test]
    fn stream_pass_stops_at_timeout_and_the_call_is_held() {
        let (clock, table, ends) = recorded(1, 1, 1);
        let pass = table
            .mint(stream_grant(&clock, "a", 10, 32))
            .expect("minted");
        clock.advance(Duration::from_secs(10));
        // The pass no longer works, and says so as an ended call.
        assert_eq!(table.find(pass.expose()), None);
        assert_eq!(table.lookup_swap(pass.expose(), "permits"), Lookup::Ended);
        // The call is still running: it keeps its slots and has not ended.
        assert_eq!(table.live(), 1);
        assert!(matches!(
            table.mint(stream_grant(&clock, "a", 10, 32)),
            Err(MintError::Busy)
        ));
        table.reap();
        assert!(ends.lock().unwrap().is_empty());
    }

    #[test]
    fn stream_call_holds_its_slots_until_released() {
        let (clock, table, ends) = recorded(1, 1, 4);
        let pass = table
            .mint(stream_grant(&clock, "a", 10, 32))
            .expect("minted");
        clock.advance(Duration::from_secs(20));
        for session in ["a", "b"] {
            assert!(
                matches!(
                    table.mint(stream_grant(&clock, session, 10, 32)),
                    Err(MintError::Busy)
                ),
                "the session and the function are held: {session}"
            );
        }
        assert!(table.release(pass.expose()));
        assert_eq!(table.live(), 0);
        assert!(table.mint(stream_grant(&clock, "a", 10, 32)).is_ok());
        assert_eq!(ends.lock().unwrap().len(), 1);
    }

    #[test]
    fn release_after_the_pass_deadline_is_recorded_and_ends_the_call_at_once() {
        let (clock, table, ends) = recorded(16, 64, 4096);
        let pass = table
            .mint(stream_grant(&clock, "a", 10, 32))
            .expect("minted");
        table.count_swap(pass.expose(), "permits", true);
        clock.advance(Duration::from_secs(11));
        // A swap after the pass stopped working counts as refused.
        assert_eq!(table.lookup_swap(pass.expose(), "permits"), Lookup::Ended);
        assert!(table.release_with(
            pass.expose(),
            Release {
                status: Some(200),
                bundle_digest: Some("b".repeat(64)),
                product_refused: false,
                answer_ended: Some(AnswerEnded::Idle),
            },
        ));
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 1, "{ends:?}");
        let end = &ends[0];
        assert_eq!(end.ended, Ended::Released);
        assert_eq!(end.status, Some(200));
        assert_eq!(end.answer_ended, Some(AnswerEnded::Idle));
        assert_eq!(end.bundle_digest.as_deref(), Some("b".repeat(64).as_str()));
        assert_eq!(
            end.swaps,
            vec![("breg".to_owned(), SwapCounts { ok: 1, refused: 1 })]
        );
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn a_release_before_the_pass_deadline_waits_for_it() {
        let (clock, table, ends) = recorded(16, 64, 4096);
        let pass = table
            .mint(stream_grant(&clock, "a", 10, 32))
            .expect("minted");
        assert!(table.release_with(
            pass.expose(),
            Release {
                status: Some(200),
                answer_ended: Some(AnswerEnded::Completed),
                ..Release::default()
            },
        ));
        assert_eq!(table.live(), 0);
        clock.advance(Duration::from_millis(9_999));
        table.reap();
        assert!(ends.lock().unwrap().is_empty());
        clock.advance(Duration::from_millis(1));
        table.reap();
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].ended, Ended::Released);
        assert_eq!(ends[0].answer_ended, Some(AnswerEnded::Completed));
    }

    #[test]
    fn unreleased_stream_call_ends_as_deadline_two_seconds_after_max() {
        let (clock, table, ends) = recorded(16, 64, 4096);
        let function = stream_function(Some(serde_json::json!({"maximumSeconds": 30})));
        let times = CallTimes::of(&function, clock.now());
        let pass = table
            .mint(PassGrant {
                deadline: times.deadline,
                bound: times.bound,
                ..grant(&clock, "a", 10)
            })
            .expect("minted");
        clock.advance(Duration::from_millis(31_999));
        table.reap();
        assert_eq!(table.lookup(pass.expose()), Lookup::Ended);
        assert!(ends.lock().unwrap().is_empty());
        assert_eq!(table.live(), 1);
        clock.advance(Duration::from_millis(1));
        table.reap();
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].ended, Ended::Deadline);
        assert_eq!(ends[0].status, None);
        assert_eq!(ends[0].answer_ended, None);
        assert_eq!(table.live(), 0);
    }

    #[test]
    fn release_after_the_call_ended_changes_nothing() {
        let (clock, table, ends) = recorded(16, 64, 4096);
        let pass = table
            .mint(stream_grant(&clock, "a", 10, 32))
            .expect("minted");
        clock.advance(Duration::from_secs(32));
        // Found at its release: the bound passed with no release.
        assert!(!table.release_with(
            pass.expose(),
            Release {
                status: Some(200),
                ..Release::default()
            },
        ));
        assert!(!table.release(pass.expose()));
        table.reap();
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].ended, Ended::Deadline);
        assert_eq!(ends[0].status, None);
    }

    #[test]
    fn released_session_ended_call_frees_its_entry_and_stays_session_ended() {
        for after_deadline in [false, true] {
            let (clock, table, ends) = recorded(16, 1, 4096);
            let pass = table
                .mint(stream_grant(&clock, "a", 10, 32))
                .expect("minted");
            assert_eq!(table.revoke_session(&SessionKey::of_cookie("a")), 1);
            if after_deadline {
                clock.advance(Duration::from_secs(12));
            }
            // The ended session's call still holds its function's slot.
            assert!(matches!(
                table.mint(stream_grant(&clock, "b", 10, 32)),
                Err(MintError::Busy)
            ));
            assert!(table.release_with(
                pass.expose(),
                Release {
                    status: Some(200),
                    answer_ended: Some(AnswerEnded::Completed),
                    ..Release::default()
                },
            ));
            // The release frees the slot at once.
            assert_eq!(table.live(), 0, "after deadline: {after_deadline}");
            let other = table
                .mint(stream_grant(&clock, "b", 10, 32))
                .expect("a free slot");
            assert!(!table.release(pass.expose()));
            if !after_deadline {
                assert!(ends.lock().unwrap().is_empty());
                clock.advance(Duration::from_secs(10));
                table.reap();
            }
            let ends = ends.lock().unwrap();
            assert_eq!(ends.len(), 1, "after deadline: {after_deadline}");
            assert_eq!(ends[0].ended, Ended::SessionEnded);
            assert_eq!(ends[0].status, None);
            assert_eq!(ends[0].answer_ended, None);
            drop(other);
        }
    }

    #[test]
    fn answer_ended_reads_only_its_closed_list() {
        for value in [
            "completed",
            "timeout",
            "idle",
            "max",
            "caller-gone",
            "failed",
        ] {
            assert_eq!(
                AnswerEnded::parse(value).map(AnswerEnded::as_str),
                Some(value)
            );
        }
        for value in ["", "Completed", "cut", " idle", "max ", "caller_gone"] {
            assert_eq!(AnswerEnded::parse(value), None, "{value:?}");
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

    pub(crate) fn service_holder(
        client: &str,
        client_id: &str,
        role: Option<&str>,
        run: Option<RunCorrelation>,
    ) -> PassHolder {
        PassHolder::Service {
            client: client.to_owned(),
            client_id: client_id.to_owned(),
            role: role.map(str::to_owned),
            run,
        }
    }

    #[test]
    fn a_pending_machine_pass_holds_capacity_and_can_end_only_after_admission() {
        let (clock, table) = table(16, 1);
        let ends = Arc::new(Mutex::new(Vec::new()));
        let captured = ends.clone();
        table.on_end(Box::new(move |ended| captured.lock().unwrap().push(ended)));
        let mut pending = grant(&clock, "a", 1);
        pending.holder = service_holder("client-pseudonym", "scheduler-client", None, None);
        let first_byte = pending.deadline;
        let pass = table.reserve_machine(pending).expect("reserved slot");
        assert_eq!(table.lookup(pass.expose()), Lookup::Ended);
        clock.advance(Duration::from_secs(1));
        table.reap();
        assert!(table.end_all().is_empty());
        assert!(matches!(
            table.mint(grant(&clock, "b", 10)),
            Err(MintError::Busy)
        ));
        assert!(ends.lock().unwrap().is_empty());

        assert_eq!(table.finish_admission(&pass, first_byte), None);
        assert_eq!(table.live(), 0);
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0].ended, Ended::Deadline);
    }

    /// Two equal draws are refused, and the pass already live keeps its
    /// grant and its place in the session's count.
    #[test]
    fn a_repeated_draw_leaves_the_live_pass_alone() {
        let (clock, table) = table(2, 4096);
        let value = || Ok("A".repeat(TOKEN_LENGTH));
        let first = grant(&clock, "a", 10);
        let pass = table
            .mint_drawn(first.clone(), State::Live, value)
            .expect("minted");
        let mut other = grant(&clock, "b", 10);
        other.function = "other".to_owned();
        assert!(matches!(
            table.mint_drawn(other, State::Live, value),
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
        let mut held = table.sessions();
        held.sort_unstable();
        let mut expected = vec![SessionKey::of_cookie("b"), SessionKey::of_cookie("c")];
        expected.sort_unstable();
        assert_eq!(held, expected, "the sessions with live passes");
        table.revoke_session(&SessionKey::of_cookie("b"));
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

    #[test]
    fn pass_holder_caller_kind_derives_from_variant_and_excludes_public() {
        let cases = [
            (
                PassHolder::Person {
                    session: SessionKey::of_cookie("a"),
                    kind: "citizen".to_owned(),
                    principal: "service-looking-pseudonym".to_owned(),
                    acting_for: None,
                },
                Some(CallContextCallerKind::Person),
            ),
            (
                service_holder(
                    "person-looking-pseudonym",
                    "scheduler-client",
                    Some("scheduler"),
                    None,
                ),
                Some(CallContextCallerKind::Service),
            ),
            (
                service_holder(
                    "person-looking-pseudonym",
                    "coordinator-client",
                    None,
                    Some(RunCorrelation {
                        id: "00000000-0000-4000-8000-000000000001".to_owned(),
                        step: "review".to_owned(),
                        attempt: 1,
                    }),
                ),
                Some(CallContextCallerKind::Service),
            ),
            (
                PassHolder::Public {
                    declaration: "d".repeat(64),
                },
                None,
            ),
        ];
        for (holder, expected) in cases {
            assert_eq!(holder.caller_kind(), expected);
        }
    }

    #[test]
    fn pass_holder_debug_retains_variant_and_omits_all_fields_transitively() {
        const MARKER: &str = "synthetic-holder-canary";
        const CLIENT_ID_MARKER: &str = "synthetic-client-id-canary";
        const ATTEMPT: u32 = 3_987_654_321;

        let attempt = ATTEMPT.to_string();
        let (clock, table) = table(16, 4096);
        let cases = [
            (
                "Person",
                PassHolder::Person {
                    session: SessionKey::of_cookie(MARKER),
                    kind: format!("{MARKER}-kind"),
                    principal: format!("{MARKER}-principal"),
                    acting_for: Some(ActingForContext {
                        register: format!("{MARKER}-register"),
                        party: format!("{MARKER}-party"),
                    }),
                },
            ),
            (
                "Service",
                service_holder(
                    &format!("{MARKER}-client"),
                    CLIENT_ID_MARKER,
                    Some(&format!("{MARKER}-role")),
                    Some(RunCorrelation {
                        id: format!("{MARKER}-run-id"),
                        step: format!("{MARKER}-run-step"),
                        attempt: ATTEMPT,
                    }),
                ),
            ),
            (
                "Public",
                PassHolder::Public {
                    declaration: format!("{MARKER}-declaration"),
                },
            ),
        ];

        for (variant, holder) in cases {
            let expected = format!("{variant} {{ .. }}");
            let expected_field = format!("holder: {expected}");

            let holder_compact = format!("{holder:?}");
            let holder_pretty = format!("{holder:#?}");
            assert!(
                holder_compact == expected && holder_pretty == expected,
                "PassHolder::{variant} debug did not match redacted shape"
            );

            let mut pass_grant = grant(&clock, "unrelated", 10);
            pass_grant.holder = holder;
            pass_grant.call_id = format!("call-{variant}");
            let grant_compact = format!("{pass_grant:?}");
            let grant_pretty = format!("{pass_grant:#?}");

            let pass = table.mint(pass_grant).expect("minted");
            let table_compact = format!("{table:?}");
            let table_pretty = format!("{table:#?}");
            let (held_compact, held_pretty) = {
                let inner = table.inner();
                (
                    format!("{:?}", inner.grants),
                    format!("{:#?}", inner.grants),
                )
            };

            let ended = table.end_all();
            assert_eq!(ended.len(), 1);
            let ended_compact = format!("{:?}", ended[0]);
            let ended_pretty = format!("{:#?}", ended[0]);

            for (surface, rendered, carries_grant) in [
                ("PassHolder compact", &holder_compact, false),
                ("PassHolder pretty", &holder_pretty, false),
                ("PassGrant compact", &grant_compact, true),
                ("PassGrant pretty", &grant_pretty, true),
                ("PassTable compact", &table_compact, false),
                ("PassTable pretty", &table_pretty, false),
                ("PassTable grants compact", &held_compact, true),
                ("PassTable grants pretty", &held_pretty, true),
                ("EndedPass compact", &ended_compact, true),
                ("EndedPass pretty", &ended_pretty, true),
            ] {
                if carries_grant {
                    assert!(
                        rendered.contains(&expected_field),
                        "{surface} debug for {variant} lost variant identity"
                    );
                    assert!(
                        rendered.contains(&ended[0].function)
                            && rendered.contains(&ended[0].call_id),
                        "{surface} debug for {variant} lost grant metadata"
                    );
                }
                assert!(
                    !rendered.contains(MARKER)
                        && !rendered.contains(CLIENT_ID_MARKER)
                        && !rendered.contains(&attempt)
                        && !rendered.contains("SessionKey")
                        && !rendered.contains("RunCorrelation")
                        && !rendered.contains("ActingForContext"),
                    "{surface} debug for {variant} leaked holder field"
                );
                assert!(
                    !rendered.contains(pass.expose()),
                    "{surface} debug for {variant} leaked minted pass"
                );
            }
        }
    }
}
