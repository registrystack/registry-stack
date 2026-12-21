//! The status list publisher: one signed Status List Token per list, held in
//! memory and served by the public list route (status-list-profile.yaml).
//!
//! Every list is read, encoded, signed and swapped in at least every
//! publication interval, and sooner when [`StatusListPublisher::notify_changed`]
//! says a list changed. A publication that fails leaves the previous token
//! served until its own `exp`; past that the list is unavailable, never
//! served stale.
//!
//! `exp` is `iat` plus the list lifetime, capped by the staleness bound past
//! the oldest last successful source observation. A list whose cap has
//! already passed is not signed again.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::{Mutex, Notify};

use super::error::StatusError;
use super::ledger::{StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::publish::ListSnapshot;
use crate::config::CredentialStatusRuntimeConfig;
use crate::signing::EvidenceSigner;

/// Bits per entry of every list Evidence publishes.
const PUBLISHED_BITS: u8 = 2;

const SECONDS_PER_HOUR: u64 = 3600;

/// Dedicated periodic publication slots that notifications cannot steal.
const MAX_PERIODIC_PASSES: usize = 2;

/// Periodic cadences per publication interval (`MAX_PERIODIC_PASSES + 1`).
/// With two dedicated periodic slots plus one separate notification slot, any
/// full pass (DB reads, encoding, signing across all lists, swap and scheduler
/// wake) completing within two thirds of `publication_interval` meets the
/// interval on both unnotified and notified readers.
const CADENCE_DIVISOR: u32 = 3;

type PassFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

fn periodic_cadence(publication_interval: Duration) -> Duration {
    if publication_interval.is_zero() {
        return Duration::from_millis(1);
    }
    (publication_interval / CADENCE_DIVISOR).max(Duration::from_millis(1))
}

async fn next_completed(
    periodic: &mut [Option<PassFuture<'_>>; MAX_PERIODIC_PASSES],
    notify: &mut Option<PassFuture<'_>>,
) {
    std::future::poll_fn(|cx| {
        let mut completed = false;
        for slot in periodic.iter_mut() {
            if let Some(pass) = slot.as_mut() {
                if pass.as_mut().poll(cx).is_ready() {
                    *slot = None;
                    completed = true;
                }
            }
        }
        if let Some(pass) = notify.as_mut() {
            if pass.as_mut().poll(cx).is_ready() {
                *notify = None;
                completed = true;
            }
        }
        if completed {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

/// The claims of one Status List Token (status-list-profile.yaml, token).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusListClaims {
    /// `service.providerId`, the credential's `iss`.
    pub iss: String,
    /// The list URI, byte for byte as credentials carry it.
    pub sub: String,
    pub iat: i64,
    pub exp: i64,
    /// The publication interval, in seconds.
    pub ttl: u64,
    pub status_list: StatusListClaim,
}

/// The `status_list` claim: two bits per entry and the compressed list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusListClaim {
    pub bits: u8,
    pub lst: String,
}

/// What the publisher puts into every token it signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationSettings {
    /// `service.providerId`.
    pub issuer: String,
    pub publication_interval: Duration,
    pub list_lifetime: Duration,
    /// How long after the oldest last successful source observation a list
    /// may stay valid.
    pub staleness_bound: Duration,
}

impl PublicationSettings {
    /// The settings a deployment's `credentialStatus` block and provider
    /// identity give.
    #[must_use]
    pub fn from_config(provider_id: &str, config: &CredentialStatusRuntimeConfig) -> Self {
        Self {
            issuer: provider_id.to_owned(),
            publication_interval: Duration::from_secs(u64::from(
                config.publication_interval_seconds.get(),
            )),
            list_lifetime: Duration::from_secs(u64::from(config.list_lifetime_seconds.get())),
            staleness_bound: Duration::from_secs(
                u64::from(config.staleness_bound_hours.get()) * SECONDS_PER_HOUR,
            ),
        }
    }

    fn ttl_seconds(&self) -> u64 {
        self.publication_interval.as_secs()
    }

    /// The instant a list published at `now` stops being valid: the list
    /// lifetime after `now`, or the staleness bound after the oldest source
    /// observation when that is earlier.
    fn expiry(&self, now: i64, oldest_observation: Option<DateTime<Utc>>) -> i64 {
        let lifetime = now.saturating_add(seconds(self.list_lifetime));
        match oldest_observation {
            Some(observed) => lifetime.min(
                observed
                    .timestamp()
                    .saturating_add(seconds(self.staleness_bound)),
            ),
            None => lifetime,
        }
    }

    /// The claims of a list published at `now`, or `None` when the
    /// staleness cap has already passed and the list must not be signed.
    pub(crate) fn claims(
        &self,
        list_uri: String,
        lst: String,
        now: DateTime<Utc>,
        oldest_observation: Option<DateTime<Utc>>,
    ) -> Option<StatusListClaims> {
        let iat = now.timestamp();
        let exp = self.expiry(iat, oldest_observation);
        (exp > iat).then(|| StatusListClaims {
            iss: self.issuer.clone(),
            sub: list_uri,
            iat,
            exp,
            ttl: self.ttl_seconds(),
            status_list: StatusListClaim {
                bits: PUBLISHED_BITS,
                lst,
            },
        })
    }
}

fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// What the list route serves for one list identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServedList {
    /// The current token, with the longest `max-age` it may be cached for.
    Token { token: Bytes, max_age_seconds: u64 },
    /// The ledger holds no such list.
    Unknown,
    /// The list exists, or may exist, and has no token valid now.
    Unavailable,
}

/// One publication run's outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PublicationReport {
    /// Lists signed and swapped in.
    pub published: usize,
    /// Lists not signed again because the staleness cap has passed.
    pub stale: usize,
    /// Lists whose read, encoding or signing failed; each keeps its previous
    /// token until that token's `exp`.
    pub failed: usize,
}

/// Outcome of signing and swapping one list snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishOutcome {
    Published,
    Stale,
    Discarded,
}

struct SnapshotToPublish<'a> {
    sequence: u64,
    list_id: &'a StatusListId,
    snapshot: &'a ListSnapshot,
    now: DateTime<Utc>,
    oldest_observation: Option<DateTime<Utc>>,
}

struct PublishedList {
    token: Bytes,
    ttl_seconds: u64,
    expires_at: i64,
    sequence: u64,
}

#[derive(Default)]
struct PublishedState {
    /// Sequence of the newest ledger listing applied to `known`.
    listing_sequence: u64,
    /// Sequence of the newest coherent ledger read applied to `oldest_observation`.
    observation_sequence: u64,
    /// The lists the last successful ledger read found, or `None` before
    /// the first one. Before that, no identifier is known to be absent.
    known: Option<BTreeSet<StatusListId>>,
    lists: BTreeMap<StatusListId, PublishedList>,
    oldest_observation: Option<DateTime<Utc>>,
}

/// Publishes and holds one signed token per status list.
pub struct StatusListPublisher {
    ledger: Arc<StatusLedger>,
    pool: ReservedPool,
    settings: PublicationSettings,
    state: RwLock<PublishedState>,
    /// Serializes only short ledger reads (never signing) so sequence numbers
    /// match actual PostgreSQL READ COMMITTED snapshot order.
    read_gate: Mutex<()>,
    next_sequence: AtomicU64,
    notify_epoch: AtomicU64,
    changed: Notify,
}

impl std::fmt::Debug for StatusListPublisher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StatusListPublisher")
            .field("ledger", &self.ledger)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl StatusListPublisher {
    #[must_use]
    pub fn new(
        ledger: Arc<StatusLedger>,
        pool: ReservedPool,
        settings: PublicationSettings,
    ) -> Self {
        Self {
            ledger,
            pool,
            settings,
            state: RwLock::default(),
            read_gate: Mutex::new(()),
            next_sequence: AtomicU64::new(0),
            notify_epoch: AtomicU64::new(0),
            changed: Notify::new(),
        }
    }

    #[must_use]
    pub const fn settings(&self) -> &PublicationSettings {
        &self.settings
    }

    /// Say that a list changed, so the publication task republishes before
    /// the interval ends. Several calls before the task wakes coalesce.
    pub fn notify_changed(&self) {
        self.notify_epoch.fetch_add(1, Ordering::Release);
        self.changed.notify_one();
    }

    fn next_sequence(&self) -> u64 {
        self.next_sequence.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Read, encode, sign and swap in every list. A failed ledger read of
    /// the list identifiers is an error and changes nothing served; a failure
    /// on one list leaves that list's previous token in place.
    pub async fn publish_all(
        &self,
        signer: &EvidenceSigner,
        now: DateTime<Utc>,
    ) -> Result<PublicationReport, StatusError> {
        self.publish_all_inner(signer, Some(now), None).await
    }

    async fn publish_all_live(
        &self,
        signer: &EvidenceSigner,
    ) -> Result<PublicationReport, StatusError> {
        self.publish_all_inner(signer, None, Some(&Utc::now)).await
    }

    async fn publish_all_inner(
        &self,
        signer: &EvidenceSigner,
        fixed_now: Option<DateTime<Utc>>,
        clock: Option<&(dyn Fn() -> DateTime<Utc> + Sync)>,
    ) -> Result<PublicationReport, StatusError> {
        let list_ids = {
            let _read = self.read_gate.lock().await;
            let (list_ids, oldest_observation) =
                self.ledger.publication_listing(&self.pool).await?;
            let oldest_observation = oldest_observation.map(|observed| observed.instant());
            let listing_sequence = self.next_sequence();
            self.record_listing_at(listing_sequence, &list_ids, oldest_observation);
            list_ids
        };
        let mut report = PublicationReport::default();
        for list_id in list_ids {
            let (snapshot_sequence, snapshot, oldest_observation, snapshot_now) = {
                let _read = self.read_gate.lock().await;
                let (snapshot, oldest_observation) =
                    match self.ledger.publication_snapshot(&self.pool, &list_id).await {
                        Ok(Some(found)) => found,
                        Ok(None) | Err(_) => {
                            report.failed += 1;
                            continue;
                        }
                    };
                let oldest_observation = oldest_observation.map(|observed| observed.instant());
                let snapshot_sequence = self.next_sequence();
                self.record_observation_at(snapshot_sequence, oldest_observation);
                let snapshot_now =
                    fixed_now.unwrap_or_else(|| clock.map_or_else(Utc::now, |now| now()));
                (
                    snapshot_sequence,
                    snapshot,
                    oldest_observation,
                    snapshot_now,
                )
            };
            match self
                .publish_snapshot_checked(
                    signer,
                    SnapshotToPublish {
                        sequence: snapshot_sequence,
                        list_id: &list_id,
                        snapshot: &snapshot,
                        now: snapshot_now,
                        oldest_observation,
                    },
                    clock,
                )
                .await
            {
                Ok(PublishOutcome::Published) => report.published += 1,
                Ok(PublishOutcome::Stale) => report.stale += 1,
                Ok(PublishOutcome::Discarded) => {}
                Err(_) => report.failed += 1,
            }
        }
        if report.failed > 0 {
            tracing::warn!(
                failed = report.failed,
                published = report.published,
                "a status list publication failed; each failed list keeps its previous token until that token expires"
            );
        }
        Ok(report)
    }

    /// Record what one successful ledger read found: the lists that exist
    /// and the oldest source observation. A list no longer in the ledger is
    /// no longer served.
    #[cfg(test)]
    pub(crate) fn record_listing(
        &self,
        list_ids: &[StatusListId],
        oldest_observation: Option<DateTime<Utc>>,
    ) {
        self.record_listing_at(self.next_sequence(), list_ids, oldest_observation);
    }

    pub(crate) fn record_listing_at(
        &self,
        sequence: u64,
        list_ids: &[StatusListId],
        oldest_observation: Option<DateTime<Utc>>,
    ) {
        let mut state = self.write_state();
        if sequence >= state.listing_sequence {
            state.listing_sequence = sequence;
            state.known = Some(list_ids.iter().cloned().collect());
            state.lists.retain(|list_id, published| {
                list_ids.contains(list_id) || published.sequence > sequence
            });
        }
        if sequence >= state.observation_sequence {
            state.observation_sequence = sequence;
            state.oldest_observation = oldest_observation;
        }
    }

    pub(crate) fn record_observation_at(
        &self,
        sequence: u64,
        oldest_observation: Option<DateTime<Utc>>,
    ) {
        let mut state = self.write_state();
        if sequence >= state.observation_sequence {
            state.observation_sequence = sequence;
            state.oldest_observation = oldest_observation;
        }
    }

    /// Encode, sign and swap in one list. `Ok(false)` when the staleness cap
    /// has passed and nothing was signed.
    #[cfg(test)]
    pub(crate) async fn publish_snapshot(
        &self,
        signer: &EvidenceSigner,
        list_id: &StatusListId,
        snapshot: &ListSnapshot,
        now: DateTime<Utc>,
        oldest_observation: Option<DateTime<Utc>>,
    ) -> Result<bool, PublicationError> {
        Ok(matches!(
            self.publish_snapshot_at(
                self.next_sequence(),
                signer,
                list_id,
                snapshot,
                now,
                oldest_observation,
            )
            .await?,
            PublishOutcome::Published
        ))
    }

    #[cfg(test)]
    pub(crate) async fn publish_snapshot_at(
        &self,
        sequence: u64,
        signer: &EvidenceSigner,
        list_id: &StatusListId,
        snapshot: &ListSnapshot,
        now: DateTime<Utc>,
        oldest_observation: Option<DateTime<Utc>>,
    ) -> Result<PublishOutcome, PublicationError> {
        self.publish_snapshot_checked(
            signer,
            SnapshotToPublish {
                sequence,
                list_id,
                snapshot,
                now,
                oldest_observation,
            },
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn publish_snapshot_with_swap_time(
        &self,
        sequence: u64,
        signer: &EvidenceSigner,
        list_id: &StatusListId,
        snapshot: &ListSnapshot,
        now: DateTime<Utc>,
        swap_now: DateTime<Utc>,
    ) -> Result<PublishOutcome, PublicationError> {
        let swap_clock = move || swap_now;
        self.publish_snapshot_checked(
            signer,
            SnapshotToPublish {
                sequence,
                list_id,
                snapshot,
                now,
                oldest_observation: None,
            },
            Some(&swap_clock),
        )
        .await
    }

    async fn publish_snapshot_checked(
        &self,
        signer: &EvidenceSigner,
        item: SnapshotToPublish<'_>,
        swap_clock: Option<&(dyn Fn() -> DateTime<Utc> + Sync)>,
    ) -> Result<PublishOutcome, PublicationError> {
        let lst = item.snapshot.encode().map_err(PublicationError::Encoding)?;
        let Some(claims) = self.settings.claims(
            self.ledger.list_uri(item.list_id),
            lst,
            item.now,
            item.oldest_observation,
        ) else {
            return Ok(PublishOutcome::Stale);
        };
        let token = signer
            .sign_status_list(&claims)
            .await
            .map_err(|_| PublicationError::Signing)?;
        if let Some(swap_now) = swap_clock.map(|clock| clock()) {
            if claims.exp <= swap_now.timestamp() {
                return Ok(PublishOutcome::Discarded);
            }
        }
        let mut state = self.write_state();
        if state.listing_sequence > item.sequence
            && state
                .known
                .as_ref()
                .is_some_and(|known| !known.contains(item.list_id))
        {
            return Ok(PublishOutcome::Discarded);
        }
        if state
            .lists
            .get(item.list_id)
            .is_some_and(|current| current.sequence > item.sequence)
        {
            return Ok(PublishOutcome::Discarded);
        }
        state.lists.insert(
            item.list_id.clone(),
            PublishedList {
                token: Bytes::from(token),
                ttl_seconds: claims.ttl,
                expires_at: claims.exp,
                sequence: item.sequence,
            },
        );
        Ok(PublishOutcome::Published)
    }

    /// What the route serves for `list_id` at `now`. A token is served only
    /// before its `exp`, with a `max-age` no longer than its `ttl` and no
    /// longer than the time it has left.
    pub fn served(&self, list_id: &StatusListId, now: DateTime<Utc>) -> ServedList {
        let state = self.read_state();
        let Some(published) = state.lists.get(list_id) else {
            return match &state.known {
                Some(known) if !known.contains(list_id) => ServedList::Unknown,
                _ => ServedList::Unavailable,
            };
        };
        let remaining = published.expires_at.saturating_sub(now.timestamp());
        if remaining <= 0 {
            return ServedList::Unavailable;
        }
        ServedList::Token {
            token: published.token.clone(),
            max_age_seconds: published
                .ttl_seconds
                .min(u64::try_from(remaining).unwrap_or(0)),
        }
    }

    /// Seconds since the oldest last successful source observation the last
    /// ledger read saw, or `None` while the staleness clock is empty.
    pub fn observation_age_seconds(&self, now: DateTime<Utc>) -> Option<u64> {
        self.read_state()
            .oldest_observation
            .map(|observed| u64::try_from((now - observed).num_seconds()).unwrap_or(0))
    }

    /// Whether the staleness bound has passed since the oldest last
    /// successful source observation.
    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.observation_age_seconds(now)
            .is_some_and(|age| age >= self.settings.staleness_bound.as_secs())
    }

    async fn publish_pass(&self, signer: &EvidenceSigner) {
        if let Err(error) = self.publish_all_live(signer).await {
            tracing::warn!(
                error = %error,
                "status list publication could not read the ledger; served lists keep their tokens until each expires"
            );
        }
    }

    /// Publish now, then again every publication interval and whenever a
    /// change is notified, until `shutdown` completes. Two dedicated periodic
    /// slots run on the periodic cadence so notification bursts cannot steal
    /// periodic capacity, while one separate notification slot serves prompt
    /// local wakes. Listing and per-list swaps follow actual snapshot order so
    /// a late older pass never
    /// overwrites a newer one. A failed run is retried at the next wake; what
    /// is served stays bounded by each token's `exp`.
    pub async fn run<F>(&self, signer: &EvidenceSigner, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        let cadence = periodic_cadence(self.settings.publication_interval);
        let mut periodic_slots: [Option<PassFuture<'_>>; MAX_PERIODIC_PASSES] = [None, None];
        let mut notify_slot: Option<PassFuture<'_>> = None;
        let mut periodic_pending = true;
        let mut started_notify_epoch = 0_u64;
        let mut next_tick = tokio::time::Instant::now() + cadence;

        loop {
            if periodic_pending {
                if let Some(slot) = periodic_slots.iter_mut().find(|slot| slot.is_none()) {
                    periodic_pending = false;
                    let epoch = self.notify_epoch.load(Ordering::Acquire);
                    started_notify_epoch = started_notify_epoch.max(epoch);
                    *slot = Some(Box::pin(self.publish_pass(signer)));
                }
            }
            if notify_slot.is_none() {
                let epoch = self.notify_epoch.load(Ordering::Acquire);
                if epoch > started_notify_epoch {
                    started_notify_epoch = epoch;
                    notify_slot = Some(Box::pin(self.publish_pass(signer)));
                }
            }

            let sleep = tokio::time::sleep_until(next_tick);
            tokio::pin!(sleep);

            tokio::select! {
                biased;
                () = &mut shutdown => return,
                () = next_completed(&mut periodic_slots, &mut notify_slot) => {}
                () = &mut sleep => {
                    let now = tokio::time::Instant::now();
                    next_tick = next_tick
                        .checked_add(cadence)
                        .filter(|&next| next > now)
                        .unwrap_or_else(|| now + cadence);
                    periodic_pending = true;
                }
                () = self.changed.notified() => {}
            }
        }
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, PublishedState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, PublishedState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Why one list was not published.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PublicationError {
    #[error("the status list could not be encoded")]
    Encoding(#[source] StatusError),
    #[error("the status list token could not be signed")]
    Signing,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periodic_cadence_scales_to_one_third_with_nonzero_floor() {
        assert_eq!(
            periodic_cadence(Duration::from_secs(60)),
            Duration::from_secs(20)
        );
        assert_eq!(
            periodic_cadence(Duration::from_secs(300)),
            Duration::from_secs(100)
        );
        assert_eq!(
            periodic_cadence(Duration::from_millis(1)),
            Duration::from_millis(1)
        );
        assert_eq!(periodic_cadence(Duration::ZERO), Duration::from_millis(1));
    }
}
