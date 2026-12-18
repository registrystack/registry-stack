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
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::Notify;

use super::error::StatusError;
use super::ledger::{StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::publish::ListSnapshot;
use crate::config::CredentialStatusRuntimeConfig;
use crate::signing::EvidenceSigner;

/// Bits per entry of every list Evidence publishes.
const PUBLISHED_BITS: u8 = 2;

const SECONDS_PER_HOUR: u64 = 3600;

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

struct PublishedList {
    token: Bytes,
    ttl_seconds: u64,
    expires_at: i64,
}

#[derive(Default)]
struct PublishedState {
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
        self.changed.notify_one();
    }

    /// Read, encode, sign and swap in every list. A failed ledger read of
    /// the list identifiers is an error and changes nothing served; a failure
    /// on one list leaves that list's previous token in place.
    pub async fn publish_all(
        &self,
        signer: &EvidenceSigner,
        now: DateTime<Utc>,
    ) -> Result<PublicationReport, StatusError> {
        let oldest_observation = self
            .ledger
            .oldest_source_observation(&self.pool)
            .await?
            .map(|observed| observed.instant());
        let list_ids = self.ledger.status_list_ids(&self.pool).await?;
        self.record_listing(&list_ids, oldest_observation);
        let mut report = PublicationReport::default();
        for list_id in list_ids {
            let snapshot = match self.ledger.status_list_snapshot(&self.pool, &list_id).await {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) | Err(_) => {
                    report.failed += 1;
                    continue;
                }
            };
            match self
                .publish_snapshot(signer, &list_id, &snapshot, now, oldest_observation)
                .await
            {
                Ok(true) => report.published += 1,
                Ok(false) => report.stale += 1,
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
    pub(crate) fn record_listing(
        &self,
        list_ids: &[StatusListId],
        oldest_observation: Option<DateTime<Utc>>,
    ) {
        let mut state = self.write_state();
        state.known = Some(list_ids.iter().cloned().collect());
        state.oldest_observation = oldest_observation;
        state.lists.retain(|list_id, _| list_ids.contains(list_id));
    }

    /// Encode, sign and swap in one list. `Ok(false)` when the staleness cap
    /// has passed and nothing was signed.
    pub(crate) async fn publish_snapshot(
        &self,
        signer: &EvidenceSigner,
        list_id: &StatusListId,
        snapshot: &ListSnapshot,
        now: DateTime<Utc>,
        oldest_observation: Option<DateTime<Utc>>,
    ) -> Result<bool, PublicationError> {
        let lst = snapshot.encode().map_err(PublicationError::Encoding)?;
        let Some(claims) =
            self.settings
                .claims(self.ledger.list_uri(list_id), lst, now, oldest_observation)
        else {
            return Ok(false);
        };
        let token = signer
            .sign_status_list(&claims)
            .await
            .map_err(|_| PublicationError::Signing)?;
        self.write_state().lists.insert(
            list_id.clone(),
            PublishedList {
                token: Bytes::from(token),
                ttl_seconds: claims.ttl,
                expires_at: claims.exp,
            },
        );
        Ok(true)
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

    /// Publish now, then again every publication interval and whenever a
    /// change is notified, until `shutdown` completes. A failed run is
    /// retried at the next wake; what is served stays bounded by each
    /// token's `exp`.
    pub async fn run<F>(&self, signer: &EvidenceSigner, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        tokio::pin!(shutdown);
        loop {
            if let Err(error) = self.publish_all(signer, Utc::now()).await {
                tracing::warn!(
                    error = %error,
                    "status list publication could not read the ledger; served lists keep their tokens until each expires"
                );
            }
            tokio::select! {
                () = &mut shutdown => return,
                () = tokio::time::sleep(self.settings.publication_interval) => {}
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
