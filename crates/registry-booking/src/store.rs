// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL store: schema, the capacity transactions, and the worker
//! queries.
//!
//! Every commitment lands through one transaction shape:
//!
//! 1. `SELECT ... FOR UPDATE` on the supply row that anchors the decision:
//!    the resource pool for an exact-time offering, the published window for
//!    an arrival window.
//! 2. A ledger snapshot whose hold expiry is evaluated *in the query*: a
//!    claim consumes capacity when it is an active booking, or an active
//!    hold whose `hold_expires_at` is still ahead of the observed now. A
//!    delayed cleanup worker therefore cannot keep an expired hold alive.
//! 3. The revision guards, with `policy.changed` winning: the revision of
//!    the policy this process actually evaluated must still be the stored
//!    one, and the facts the request resolved must not have been replaced
//!    by a records swap. Both are checked under the anchor, after every
//!    lock wait, so a commitment never carries a stale evaluation forward.
//! 4. The pure evaluators from `registry-booking-core`, in memory, inside
//!    the lock but never doing I/O. The task grant's expiry is re-checked
//!    here too, against a fresh observation of the clock taken after the
//!    waits, so a grant that lapses before the commit never books. A new
//!    hold's expiry starts at that same observation, so lock waits do not
//!    shorten its time to live.
//! 5. The claim, the idempotency attempt, the history event, and the outbox
//!    rows, written in that same transaction. The lifecycle writes carry
//!    the observed revision and the active state in their own predicates,
//!    so a second writer that accepted the same observed state changes
//!    nothing.
//! 6. Commit.
//!
//! Workers claim due work with `FOR UPDATE SKIP LOCKED`, a limit, and a
//! dispatch lease: a claimed intent is not claimable again until its lease
//! passes, and an outcome write only lands for the attempt that owns it.

use registry_platform_config::{
    DatabasePoolConfig, DatabaseTransport, DatabaseTransportError, DevelopmentWitness,
};
use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(feature = "postgres-test")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "postgres-test")]
use tokio::sync::Notify;

use chrono::{DateTime, TimeDelta, Utc};
use deadpool_postgres::{
    GenericClient as DeadpoolGenericClient, Manager, ManagerConfig, Pool, RecyclingMethod, Runtime,
};
use registry_booking_core::{
    assess_window_record_impact, covering_opening, evaluate_exact_time_bundle,
    evaluate_exact_time_physical_bundle, evaluate_hold_state, evaluate_window_admission,
    location_closure_intervals, location_open_intervals, maximum_concurrent_units,
    AdditionalAllocationRequest, AdmissionRefusal, AllocationDocument, AllocationError,
    AllocationInterval, AllocationLimits, AllocationRequirementDocument, BookingDiagnostic,
    BookingFacts, BookingPolicy, BundleAdmission, BundleAllocation, BundleEvaluationError,
    ExactTimeBundleContext, ExactTimeBundleLineContext, ExternalReference, LedgerClaim, LedgerKind,
    LedgerSnapshot, PartyCounts, PartyReference, PolicyCheckReason, PoolMember, PublishedWindow,
    StandingAllocation, APPOINTMENT_CANCELLED_TRIGGER, APPOINTMENT_CONFIRMED_TRIGGER,
    APPOINTMENT_RESCHEDULED_TRIGGER,
};
use registry_platform_calendar::CalendarInterval;
use registry_platform_config::SecretResolver;
use registry_platform_dispatch::postgres::{cancel_unattempted, JobKey, JobTable};
use registry_platform_metrics::{
    sample_error_class, ScrapeDeadline, CLASS_NO_TIME_LEFT, CLASS_POOL,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio_postgres::{Config as PgConfig, Row};
use uuid::Uuid;

use crate::config::{describe_secret_failure, DatabaseConfig};
use crate::hooks::{ActivatedHooks, HookCaptureError};

mod activation;
pub use activation::{posture_mismatch, POSTURE_MISMATCH};
mod attempt_key;
mod attendance;
mod operational;
mod resource_availability;
mod source_busy;
pub use activation::{
    activation_layout, policy_pool_ids, Activation, ActivationOutcome, ActivationPlan,
    ActivationRequest, ActivePackage, DeployedPolicy, RoleMode, SchemaState, SINGLE_ROLE_STATEMENT,
};
use activation::{apply_migrations_in, check_active_package_in, schema_state_in};
pub use attempt_key::attempt_key_reference;
pub use operational::OperationalAppointmentRow;
pub use resource_availability::{ResourceSupplyImpact, ResourceSupplyImpacts};
pub use source_busy::{resource_interval_is_available, BusyStoreError};

const BOOKING_MIGRATION: &str = include_str!("../migrations/0200_scheduling.sql");
const ACTIVATION_POSTURE_MIGRATION: &str =
    include_str!("../migrations/0201_activation_posture.sql");
const INTENT_EVENT_PRODUCT_MIGRATION: &str =
    include_str!("../migrations/0202_intent_event_product.sql");
/// Every schema version, in the order it is applied. The baseline is
/// version [`BASELINE_SCHEMA_VERSION`], above every version an earlier
/// release applied; each later migration takes the next number.
const SCHEMA_VERSIONS: [i64; 3] = [200, 201, 202];
/// The baseline schema version. A ledger holding any version below it was
/// left by an earlier pre-1.0 release, which this release refuses by name:
/// version 100 is the v0.42.0 and v0.43.0 baseline, whose outbox and hook
/// delivery tables are not the shared dispatch shape this release reads.
const BASELINE_SCHEMA_VERSION: i64 = 200;
/// The most undelivered intents one operator query returns. This matches the
/// product's 200-item maximum for public listings, so an operator read does
/// not create a second, unbounded listing policy.
pub const MAXIMUM_UNDELIVERED_INTENTS_LIMIT: i64 = 200;
const _: () = assert!(
    versions_start_at_baseline_and_increase(&SCHEMA_VERSIONS),
    "Booking migrations must start at BASELINE_SCHEMA_VERSION and strictly increase"
);

const fn versions_start_at_baseline_and_increase(versions: &[i64]) -> bool {
    if versions.is_empty() || versions[0] != BASELINE_SCHEMA_VERSION {
        return false;
    }
    let mut index = 1;
    while index < versions.len() {
        if versions[index] <= versions[index - 1] {
            return false;
        }
        index += 1;
    }
    true
}

/// Refuse, by name, a ledger a pre-1.0 release left: any version below the
/// 1.0 baseline. It is taken before any pending or newer check.
fn refuse_pre_1_0_schema(applied: &[i64]) -> Result<(), StoreError> {
    if applied
        .iter()
        .any(|version| *version < BASELINE_SCHEMA_VERSION)
    {
        return Err(StoreError::Pre1_0Schema {
            versions: applied.to_vec(),
        });
    }
    Ok(())
}

/// Serializes schema migration and package activation on one transaction
/// lock. A second `bookingctl apply` waits here until the first commits or
/// rolls back, so two applies never race the ledger. The key spells the ASCII
/// bytes of "sched".
const MIGRATION_LOCK_KEY: i64 = 0x7363_6865_6475_6c65;

/// The advisory-lock namespace the hold ceiling serializes one caller in. The
/// second half of the key hashes the deployment's schema with the caller's
/// verified issuer and subject, so two deployments sharing a database do not
/// serialize each other. The lock is a transaction lock: PostgreSQL releases
/// it when the capacity transaction ends, committed or rolled back. The
/// namespace spells the ASCII bytes of "SCHD".
const HOLD_CEILING_LOCK_NAMESPACE: i32 = 0x5343_4844;

/// The advisory-lock namespace the offering-wide duplicate-active check
/// serializes one `(offering, duplicate_key)` pair in. Two concurrent direct
/// appointments targeting different windows of one arrival-window offering
/// lock distinct supply anchors, so taking this transaction lock after the
/// supply anchors and before reading the ledger snapshot serializes them
/// without introducing a supply/lock cycle. The namespace spells the ASCII
/// bytes of "SCDK".
const DUPLICATE_KEY_LOCK_NAMESPACE: i32 = 0x5343_444b;

/// The deployment's clock: the instant the HTTP edge stamps on each request,
/// the store's authorization re-checks and hold expiry inside a capacity
/// transaction, and the runtime workers' passes all read it. Production
/// observes the system clock; the database suite pins one, so a test's
/// slots and windows sit at a fixed time of day and an expiry boundary is
/// crossed deterministically inside a transaction. The clock sits behind a
/// shared lock so every handle cloned from one store reads the same time.
pub type Clock = std::sync::Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
type SharedClock = std::sync::Arc<std::sync::RwLock<Clock>>;

fn system_clock() -> SharedClock {
    std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(Utc::now)))
}

/// Mark one runtime transaction as understanding the atomic allocation
/// ledger. The migration-owned triggers refuse writers that omit this local
/// marker, and PostgreSQL clears it at commit or rollback.
async fn mark_allocation_writer(
    transaction: &deadpool_postgres::Transaction<'_>,
) -> Result<(), StoreError> {
    transaction
        .batch_execute("SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{message}")]
    PostureMismatch {
        message: &'static str,
        action: &'static str,
    },
    #[error(transparent)]
    DatabaseTransport(#[from] DatabaseTransportError),
    #[error("PostgreSQL 17 or newer is required; upgrade the database server before activating or serving a package")]
    UnsupportedPostgres,
    #[error("the Booking database configuration is invalid")]
    Configuration,
    #[error("the undelivered-intents limit must be between 1 and 200")]
    InvalidUndeliveredIntentsLimit,
    #[error("the Booking database secret could not be resolved: {0}")]
    SecretConfiguration(String),
    #[error("the Booking database is not in the state this runtime expects")]
    Corrupt,
    /// A retained policy still holds a member this release does not read:
    /// a member it removed, or the `id` of an entry stored in the list form.
    #[error("a policy stored by an earlier release holds `{member}`, which this release does not read; Booking state stored by an earlier release is not readable after the upgrade, so start Booking from a new database")]
    StoredByEarlierRelease { member: &'static str },
    #[error("the bounded Booking capacity snapshot is too large to evaluate")]
    CapacitySnapshotTooLarge,
    #[error(
        "the Booking database uses a pre-1.0 schema (versions {}); this release supports fresh installs only. Create a fresh database and apply the package",
        schema_versions(versions)
    )]
    Pre1_0Schema { versions: Vec<i64> },
    #[error("the Booking database belongs to another deployment")]
    DeploymentIdentity,
    /// A commit whose acknowledgment never arrived and whose outcome could
    /// not be read back: it may have taken effect.
    #[error(
        "a Booking commit was not acknowledged and its outcome could not be read back; it may have taken effect"
    )]
    Unacknowledged,
    /// The schema is behind this release. Only `bookingctl apply`
    /// migrates it.
    #[error(
        "the Booking database schema is behind this release (pending versions {}); run `bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`",
        schema_versions(pending)
    )]
    SchemaPending { pending: Vec<i64> },
    #[error(
        "the Booking database holds schema version {version}, newer than this release knows; run the Booking release that applied it"
    )]
    SchemaNewer { version: i64 },
    /// The runtime role cannot read the activation ledger its search path
    /// reaches: it lacks USAGE on the schema, which would otherwise read as
    /// an empty database, or SELECT on a ledger table, as a rotated runtime
    /// role does before apply grants it.
    #[error(
        "the Booking runtime role cannot read the activation ledger in schema {schema}; run `bookingctl apply --runtime-config FILE` to grant the runtime role its privileges, then rerun `bookingctl plan --runtime-config FILE`"
    )]
    LedgerUnreadable { schema: String },
    #[error(
        "no Booking package has been applied to this database; run `bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`"
    )]
    NotActivated,
    /// The ledger recorded another database identity. Only the key is
    /// named: the two values are operator identifiers, not a diagnosis.
    #[error(
        "the database identity recorded by the activation ledger differs from the runtime configuration at identity.databaseId; point database.runtimeUrlRef and database.migrationUrlRef at the database this deployment owns, or correct identity.databaseId"
    )]
    DatabaseIdMismatch,
    #[error(
        "package {digest} is already the active package on this database; nothing needs applying"
    )]
    PackageAlreadyActive { digest: String },
    #[error(
        "the verified package {candidate} is not the active package {active} on this database; run `bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`"
    )]
    PackageNotActive { active: String, candidate: String },
    /// The ledger recorded split role mode, and the runtime credential can
    /// now write the ledger: a grant was added after the apply, or the role
    /// gained the migration role's authority.
    #[error(
        "the activation ledger records split role mode, but the runtime credential can now write the ledger; run `bookingctl apply --runtime-config FILE` to reissue the runtime role's grants and record the role mode it holds"
    )]
    RoleModeDrift,
    /// The runtime role differs from the migration role but can still write
    /// the ledger indirectly, through an object it owns, a TRIGGER or schema
    /// CREATE privilege, or a trigger already attached to a Booking
    /// table, which the grants apply issues cannot take away. The text names
    /// the statement that separates the roles.
    #[error("{0}")]
    SplitRoleWeakened(String),
    /// A split runtime role no longer holds every grant apply issued it,
    /// which moving an object's ownership back to the migration role takes
    /// away. The field names the runtime role.
    #[error(
        "the runtime role {0} no longer holds every grant `bookingctl apply` issues it; run `bookingctl apply --runtime-config FILE` to reissue them"
    )]
    RuntimeGrantsMissing(String),
    /// The retained hook deliveries could not be compared with the
    /// candidate's destinations.
    #[error(
        "the retained hook deliveries could not be compared with the candidate's hook destinations: the candidate's hooks did not activate, the deliveries could not be read, or one of them names a handler Booking does not run"
    )]
    RetainedHookBindings,
    /// The hook half of the terminal dispatch retention pass failed. The
    /// cause is value-free: a refused bound or the server's SQLSTATE.
    #[error("the Booking dispatch retention pass could not complete: {0}")]
    DispatchRetention(#[source] registry_platform_hooks::delivery::RetentionError),
    /// A delivery-intent dispatch pass could not complete: the claim, the
    /// liveness read, or the outcome write was refused. The cause is
    /// value-free; the dispatch core reports it as an operational event.
    #[error("the Booking delivery intent dispatch pass could not complete")]
    IntentDispatch,
    /// The environment records would retire or reduce supply that live
    /// appointments or holds still occupy. The swap is refused whole, so the
    /// operator either keeps the supply or closes what stands on it first.
    #[error(
        "the environment records retire, move, or reduce {0}, which live appointments or holds still occupy"
    )]
    FactsInUse(String),
    #[error(
        "window {window} changed without advancing its revision beyond {current}; proposed revision is {proposed}"
    )]
    WindowRevision {
        window: String,
        current: u64,
        proposed: u64,
    },
    #[error("the proposed policy would strand standing commitments: {0}")]
    PolicyInUse(String),
    /// A commitment asked to serialize against supply no publication
    /// anchored. Naming the reference is what makes this an operator's
    /// deployment gap in the diagnostics rather than an unexplained
    /// inconsistency; the caller is told only that the deployment is
    /// unavailable.
    #[error("the Booking deployment anchors no supply for {0}")]
    UnanchoredSupply(String),
    /// A resource pool and a published window claim the same supply
    /// identifier. The two publish paths would write one anchor row between
    /// them, so the identifier is refused by name at whichever of them
    /// arrives second.
    #[error("the supply identifier {0}")]
    SupplyIdentifierCollision(String),
    /// A policy and the window records it governs contradict each other.
    /// The authoring tool refuses the same combination against the files on
    /// an operator's disk; this is that refusal taken at the write, where
    /// both sides are the deployed ones.
    #[error("the policy and the window records it governs disagree: {0}")]
    CombinedInvariant(String),
    // Both carry the driver's own account of what went wrong. Neither the
    // pool nor the driver repeats the connection string in its message, so
    // naming the cause costs no credential.
    #[error("the Booking query failed: {0}")]
    Query(#[from] tokio_postgres::Error),
    #[error("the Booking database connection could not be established: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
}

fn schema_versions(versions: &[i64]) -> String {
    versions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

impl StoreError {
    /// Whether this is a refusal the operator answers by changing an input
    /// or running another command, as opposed to a database that is
    /// unreachable or failed.
    #[must_use]
    pub fn is_activation_refusal(&self) -> bool {
        matches!(
            self,
            Self::Pre1_0Schema { .. }
                | Self::SchemaPending { .. }
                | Self::SchemaNewer { .. }
                | Self::NotActivated
                | Self::DatabaseIdMismatch
                | Self::PostureMismatch { .. }
                | Self::PackageAlreadyActive { .. }
                | Self::PackageNotActive { .. }
                | Self::RoleModeDrift
                | Self::SplitRoleWeakened(_)
                | Self::RuntimeGrantsMissing(_)
                | Self::LedgerUnreadable { .. }
                | Self::RetainedHookBindings
                | Self::StoredByEarlierRelease { .. }
                | Self::DeploymentIdentity
                | Self::PolicyInUse(_)
                | Self::CombinedInvariant(_)
                | Self::SupplyIdentifierCollision(_)
        )
    }
}

/// The work waiting in one queue: a count per stored state, and the age in
/// seconds of the oldest pending item (zero when none is pending or the
/// oldest is not yet due).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QueueDepth {
    pub by_state: Vec<(String, i64)>,
    pub oldest_pending_age_seconds: i64,
}

#[derive(Clone)]
pub struct PostgresStore {
    pool: Pool,
    clock: SharedClock,
    busy_source_bindings: Arc<std::collections::BTreeMap<String, Vec<String>>>,
    /// Test switches that report the next capacity commits that took effect
    /// as unacknowledged, and the next read-back of one as unreadable.
    #[cfg(feature = "postgres-test")]
    lose_acknowledgment: Arc<AtomicUsize>,
    #[cfg(feature = "postgres-test")]
    fail_read_back: Arc<AtomicBool>,
    #[cfg(feature = "postgres-test")]
    pause_operational_page: Arc<AtomicBool>,
    #[cfg(feature = "postgres-test")]
    operational_page_paused: Arc<Notify>,
    #[cfg(feature = "postgres-test")]
    resume_operational_page: Arc<Notify>,
    /// What another session does just before the next read-back.
    #[cfg(feature = "postgres-test")]
    read_back_interleave: Arc<std::sync::Mutex<Option<ReadBackInterleave>>>,
    /// The session holding a witness lock, until the test releases it.
    #[cfg(feature = "postgres-test")]
    held_witness_lock: Arc<std::sync::Mutex<Option<deadpool_postgres::Client>>>,
}

/// What another session does just before a read-back.
#[cfg(feature = "postgres-test")]
enum ReadBackInterleave {
    /// Run a statement and commit it: a change the read-back must see.
    Commit(String),
    /// Take the lock the read-back must wait on, and keep it.
    HoldWitnessLock,
}

impl PostgresStore {
    /// Bind each resource to the configured source ids whose fresh coverage
    /// every new allocation must satisfy. Profiles remain the authority
    /// source; this derived index contains no credentials or caller data.
    #[must_use]
    pub fn with_busy_source_profiles(
        mut self,
        profiles: &std::collections::BTreeMap<String, crate::source_busy::BusyImportProfileConfig>,
    ) -> Self {
        let mut bindings = std::collections::BTreeMap::<String, Vec<String>>::new();
        for profile in profiles.values() {
            for resource in &profile.resources {
                bindings
                    .entry(resource.clone())
                    .or_default()
                    .push(profile.source_id.clone());
            }
        }
        for sources in bindings.values_mut() {
            sources.sort();
            sources.dedup();
        }
        self.busy_source_bindings = Arc::new(bindings);
        self
    }

    /// One observation of the store's clock: a request's own `now` at the
    /// edge, and the time an authorization re-check inside a transaction is
    /// decided under. Production observes the system clock.
    pub(crate) fn observed_now(&self) -> DateTime<Utc> {
        let clock = self
            .clock
            .read()
            .expect("the store clock is never held across a panic");
        clock()
    }

    /// The task-grant re-check at decision time: one fresh observation of
    /// the store's clock, taken after every wait and immediately before the
    /// final writes, so a grant that lapsed while this transaction waited
    /// for a lock never commits. The rest of the transaction keeps the
    /// request's own single `now`, with two exceptions, both decided at that
    /// post-lock observation: this authorization-currency re-check, and a
    /// new hold's expiry. `create_hold` takes the observation itself, checks
    /// the grant against it, and starts the hold's TTL at the same instant.
    fn recheck_grant(&self, commitment: &Commitment<'_>) -> Result<(), CommitError> {
        check_grant_current_at(commitment, self.observed_now())
    }

    /// Pin the store's clock, which the HTTP edge, the authorization
    /// re-checks, and the worker passes read. Test-only: production always
    /// observes the system clock. Every handle cloned from this store reads
    /// the pinned time.
    #[cfg(feature = "postgres-test")]
    pub fn pin_clock(&self, clock: Clock) {
        *self
            .clock
            .write()
            .expect("the store clock is never held across a panic") = clock;
    }

    /// Report the next capacity commit as unacknowledged after it took
    /// effect, as a connection lost during `COMMIT` does. Test-only, and
    /// shared by every handle cloned from this store.
    #[cfg(feature = "postgres-test")]
    pub fn lose_next_commit_acknowledgment(&self) {
        self.lose_next_commit_acknowledgments(1);
    }

    /// [`Self::lose_next_commit_acknowledgment`] for the next `commits`
    /// capacity commits. Test-only.
    #[cfg(feature = "postgres-test")]
    pub fn lose_next_commit_acknowledgments(&self, commits: usize) {
        self.lose_acknowledgment.store(commits, Ordering::SeqCst);
    }

    /// Make the next read-back of an unacknowledged commit unreadable, as a
    /// database that cannot be reached again does. Test-only.
    #[cfg(feature = "postgres-test")]
    pub fn fail_next_read_back(&self) {
        self.fail_read_back.store(true, Ordering::SeqCst);
    }

    /// Just before the next read-back, run `statement` on another session and
    /// commit it: a change the read-back must see. Test-only.
    #[cfg(feature = "postgres-test")]
    pub fn commit_before_next_read_back(&self, statement: &str) {
        self.set_read_back_interleave(ReadBackInterleave::Commit(statement.to_owned()));
    }

    /// Just before the next read-back, take the witness lock that read-back
    /// waits on, on another session, and keep it until
    /// [`Self::release_witness_lock`]. Test-only.
    #[cfg(feature = "postgres-test")]
    pub fn hold_witness_lock_at_next_read_back(&self) {
        self.set_read_back_interleave(ReadBackInterleave::HoldWitnessLock);
    }

    /// Release the lock [`Self::hold_witness_lock_at_next_read_back`] had
    /// taken. Test-only.
    #[cfg(feature = "postgres-test")]
    pub async fn release_witness_lock(&self) {
        let client = self
            .held_witness_lock
            .lock()
            .expect("the held witness lock is never held across a panic")
            .take()
            .expect("a read-back ran while the witness lock was held");
        client
            .batch_execute("COMMIT")
            .await
            .expect("the interleaved session commits");
    }

    #[cfg(feature = "postgres-test")]
    fn set_read_back_interleave(&self, interleave: ReadBackInterleave) {
        *self
            .read_back_interleave
            .lock()
            .expect("the read-back interleave is never held across a panic") = Some(interleave);
    }

    /// Run the interleaved session's part, if one is set. Test-only.
    #[cfg(feature = "postgres-test")]
    async fn run_read_back_interleave(&self, witness: Witness) {
        let interleave = self
            .read_back_interleave
            .lock()
            .expect("the read-back interleave is never held across a panic")
            .take();
        let Some(interleave) = interleave else {
            return;
        };
        let client = self
            .client()
            .await
            .expect("the interleaved session connects");
        match interleave {
            ReadBackInterleave::Commit(statement) => client
                .batch_execute(&format!("BEGIN; {statement}; COMMIT"))
                .await
                .expect("the interleaved statement commits"),
            ReadBackInterleave::HoldWitnessLock => {
                let (Witness::Attempt(id) | Witness::Activation(id)) = witness else {
                    panic!("only a witness that is read back has a lock");
                };
                client
                    .batch_execute("BEGIN")
                    .await
                    .expect("the interleaved session begins");
                client
                    .execute("SELECT pg_advisory_xact_lock($1)", &[&witness_lock(id)])
                    .await
                    .expect("the interleaved session takes the witness lock");
                *self
                    .held_witness_lock
                    .lock()
                    .expect("the held witness lock is never held across a panic") = Some(client);
            }
        }
    }

    /// Pause the next operational page after its parent rows are read and
    /// before its allocation rows are read. Test-only: this makes a
    /// concurrent lifecycle write deterministic when proving snapshot
    /// coherence.
    #[cfg(feature = "postgres-test")]
    pub fn pause_next_operational_page_between_queries(&self) {
        self.pause_operational_page.store(true, Ordering::SeqCst);
    }

    /// Wait until the armed operational page reaches its between-query
    /// pause. Test-only.
    #[cfg(feature = "postgres-test")]
    pub async fn wait_for_operational_page_pause(&self) {
        self.operational_page_paused.notified().await;
    }

    /// Let a paused operational page finish. Test-only.
    #[cfg(feature = "postgres-test")]
    pub fn release_operational_page_pause(&self) {
        self.resume_operational_page.notify_one();
    }

    async fn pause_operational_page_if_requested(&self) {
        #[cfg(feature = "postgres-test")]
        if self.pause_operational_page.swap(false, Ordering::SeqCst) {
            self.operational_page_paused.notify_one();
            self.resume_operational_page.notified().await;
        }
    }

    /// Whether the test switch reports this commit as unacknowledged. Always
    /// false outside tests.
    fn acknowledgment_lost(&self) -> bool {
        #[cfg(feature = "postgres-test")]
        {
            self.lose_acknowledgment
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
        }
        #[cfg(not(feature = "postgres-test"))]
        {
            false
        }
    }

    /// Whether the test switch makes this read-back unreadable. Always false
    /// outside tests.
    fn read_back_fails(&self) -> bool {
        #[cfg(feature = "postgres-test")]
        {
            self.fail_read_back.swap(false, Ordering::SeqCst)
        }
        #[cfg(not(feature = "postgres-test"))]
        {
            false
        }
    }

    /// Commit a capacity transaction whose decision is already written.
    ///
    /// A `COMMIT` whose acknowledgment never arrives may still have taken
    /// effect, as when the connection is lost after it reached the database.
    /// One the server refused at `ERROR` severity rolled back. Any other is
    /// uncertain, and [`Self::finish_commit`] reads it back on another
    /// connection by its `witness`, the row only this writer writes, never by
    /// its transaction id: after a failover to a standby that never received
    /// the `COMMIT`, the promoted server can hand the same id to another
    /// transaction. The read-back first waits a bounded time for the lock the
    /// transaction held, so a commit still in flight lands before the witness
    /// is read. A witness present is answered as committed, one absent as the
    /// query failure it was, and a lock wait past the bound or an unreadable
    /// witness as [`CommitError::Unacknowledged`].
    ///
    /// A commitment's task grant is re-checked after the witness lock is
    /// taken, so no database round trip separates that re-check from the
    /// `COMMIT` it guards.
    async fn commit_capacity(
        &self,
        transaction: deadpool_postgres::Transaction<'_>,
        grant: Option<&Commitment<'_>>,
        witness: Witness,
    ) -> Result<CapacityCommit, CommitError> {
        witness.hold(&transaction).await?;
        if let Some(commitment) = grant {
            self.recheck_grant(commitment)?;
        }
        match transaction.commit().await {
            Ok(()) if !self.acknowledgment_lost() => Ok(CapacityCommit::Acknowledged),
            Ok(()) => Ok(CapacityCommit::Uncertain {
                witness,
                failure: None,
            }),
            Err(error) if rolled_back(&error) => Err(CommitError::Query(error)),
            Err(error) => Ok(CapacityCommit::Uncertain {
                witness,
                failure: Some(error),
            }),
        }
    }

    /// Finish what [`Self::commit_capacity`] answered, reading an uncertain
    /// commit back. `client` is the connection that commit ran on.
    async fn finish_commit(
        &self,
        client: deadpool_postgres::Client,
        committed: Result<CapacityCommit, CommitError>,
    ) -> Result<(), CommitError> {
        let (witness, failure) = match committed? {
            CapacityCommit::Acknowledged => return Ok(()),
            CapacityCommit::Uncertain { witness, failure } => (witness, failure),
        };
        // Give up the first connection before the read-back takes one, so
        // uncertain commits never wait for each other's connection. Closing
        // it is safe: this session can no longer tell the outcome, and
        // closing cannot change it. A server still committing finishes and
        // keeps the witness lock until then, and the read-back waits for that
        // lock. The session is not returned to the pool, because its state is
        // unknown.
        drop(deadpool_postgres::Client::take(client));
        match self.read_back(witness).await {
            ReadBack::Committed => {
                tracing::warn!(
                    "a Booking capacity commit was not acknowledged but took effect; it is answered as committed"
                );
                Ok(())
            }
            ReadBack::RolledBack => {
                Err(failure.map_or(CommitError::Unacknowledged, CommitError::Query))
            }
            ReadBack::Unknown => {
                tracing::error!(
                    "a Booking capacity commit was not acknowledged and its outcome could not be read back"
                );
                Err(CommitError::Unacknowledged)
            }
        }
    }

    /// Read back whether the transaction `witness` names committed, on a
    /// pooled connection in a transaction that writes nothing.
    async fn read_back(&self, witness: Witness) -> ReadBack {
        if self.read_back_fails() || matches!(witness, Witness::FactsRevision) {
            return ReadBack::Unknown;
        }
        #[cfg(feature = "postgres-test")]
        self.run_read_back_interleave(witness).await;
        let Ok(mut client) = self.client().await else {
            return ReadBack::Unknown;
        };
        let Ok(transaction) = client.transaction().await else {
            return ReadBack::Unknown;
        };
        if transaction
            .batch_execute(READ_BACK_LOCK_TIMEOUT)
            .await
            .is_err()
        {
            return ReadBack::Unknown;
        }
        witness
            .read(&transaction)
            .await
            .unwrap_or(ReadBack::Unknown)
    }
}

/// How long a read-back waits for the lock its transaction held. A wait
/// past it leaves the outcome unknown.
const READ_BACK_LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '1s'";

/// Whether a `COMMIT` that returned `error` is known to have rolled back.
/// Only an error the server reported at `ERROR` severity proves it. A
/// session that ended while it committed, with a `FATAL` report or none,
/// may have committed first.
fn rolled_back(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|error| {
        error.parsed_severity() == Some(tokio_postgres::error::Severity::Error)
    })
}

/// What an unacknowledged capacity commit is read back by: something only
/// that writer wrote.
#[derive(Clone, Copy, Debug)]
enum Witness {
    /// The idempotency attempt row a commitment inserts.
    Attempt(Uuid),
    /// The ledger row an activation appends.
    Activation(Uuid),
    /// A records swap writes no row of its own, and a moved facts revision
    /// may be this swap or a later one, so it is never read back: a lost
    /// acknowledgment is answered unacknowledged and the operator reruns the
    /// wholesale swap.
    FactsRevision,
}

impl Witness {
    /// Take the lock a read-back waits on, inside the transaction about to
    /// commit.
    async fn hold(
        self,
        transaction: &deadpool_postgres::Transaction<'_>,
    ) -> Result<(), CommitError> {
        if let Self::Attempt(id) | Self::Activation(id) = self {
            transaction
                .execute("SELECT pg_advisory_xact_lock($1)", &[&witness_lock(id)])
                .await?;
        }
        Ok(())
    }

    /// Wait for the lock [`Self::hold`] took, then read the witness.
    async fn read(
        self,
        transaction: &deadpool_postgres::Transaction<'_>,
    ) -> Result<ReadBack, tokio_postgres::Error> {
        let present = |statement: &'static str, id: Uuid| async move {
            transaction
                .execute("SELECT pg_advisory_xact_lock($1)", &[&witness_lock(id)])
                .await?;
            let present: bool = transaction.query_one(statement, &[&id]).await?.get(0);
            Ok(if present {
                ReadBack::Committed
            } else {
                ReadBack::RolledBack
            })
        };
        match self {
            Self::Attempt(id) => {
                present(
                    "SELECT EXISTS (SELECT 1 FROM scheduling_attempts WHERE attempt_id = $1)",
                    id,
                )
                .await
            }
            Self::Activation(id) => {
                present(
                    "SELECT EXISTS (SELECT 1 FROM scheduling_activations WHERE activation_id = $1)",
                    id,
                )
                .await
            }
            Self::FactsRevision => Ok(ReadBack::Unknown),
        }
    }
}

/// The transaction advisory lock key a witness id takes: its first eight
/// bytes. Two ids sharing a key only make one read-back wait on the other.
fn witness_lock(id: Uuid) -> i64 {
    let bytes = id.as_bytes();
    i64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// What a capacity `COMMIT` answered, short of a refusal.
#[must_use = "an uncertain capacity commit is read back only by `finish_commit`"]
#[derive(Debug)]
enum CapacityCommit {
    Acknowledged,
    /// The commit may or may not have taken effect. `failure` is the error it
    /// returned, if any.
    Uncertain {
        witness: Witness,
        failure: Option<tokio_postgres::Error>,
    },
}

/// What reading back an unacknowledged capacity commit found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadBack {
    Committed,
    RolledBack,
    Unknown,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptState {
    Completed,
    Refused,
}

impl AttemptState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Refused => "refused",
        }
    }
}

/// One appointment or hold claim row. This is also the replay receipt body:
/// a stored attempt carries these fields, so a replayed response is the
/// original response, not a re-derivation from live state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRow {
    pub claim_id: Uuid,
    pub kind: LedgerKind,
    pub state: ClaimState,
    pub offering: String,
    pub supply_id: String,
    pub channel: Option<String>,
    pub displayed_start: DateTime<Utc>,
    pub displayed_end: DateTime<Utc>,
    pub occupied_start: DateTime<Utc>,
    pub occupied_end: DateTime<Utc>,
    pub units: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocations: Vec<AllocationDocument>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<PartyCounts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub party_references: Vec<PartyReference>,
    /// A source-bound manager selected from the fixed signed task subject.
    /// Absence means the verified owner pair remains the manager.
    #[serde(skip)]
    pub source_manager: Option<SourceBoundManager>,
    pub duplicate_key: Option<String>,
    #[serde(default)]
    pub external_references: Vec<ExternalReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_expires_at: Option<DateTime<Utc>>,
    pub revision: i64,
    pub policy_revision: i64,
    /// The pseudonym of the caller that booked, which history and audit
    /// carry. It decides nothing: ownership is `owner`.
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<DateTime<Utc>>,
    /// The verified caller that owns the claim, read from its row. It is
    /// never serialized, so a receipt, a payload, or a hook projection built
    /// from a claim cannot carry it, and a claim read back from a receipt has
    /// none. `None` also covers an owner erased after its retention window,
    /// or a claim written before owners were stored; no caller owns either.
    #[serde(skip)]
    pub owner: Option<ClaimOwner>,
}

/// The verified token issuer and subject that own a claim. Every ownership
/// decision compares these, never the pseudonym, so rotating the audit hash
/// key leaves each hold and appointment with the caller that booked it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimOwner {
    pub issuer: String,
    pub subject: String,
}

/// A stable source-local manager identity. Only an exact current task grant
/// from the same source can exercise it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBoundManager {
    pub source_issuer: String,
    pub subject: String,
}

impl ClaimRow {
    /// Whether the verified `issuer` and `subject` own this claim. A claim
    /// with no stored owner is owned by nobody.
    #[must_use]
    pub fn is_owned_by(&self, issuer: &str, subject: &str) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|owner| owner.issuer == issuer && owner.subject == subject)
    }

    /// Whether a commitment carries the authority that manages this claim.
    /// Source-bound claims never fall back to their creating actor.
    fn is_managed_by(&self, commitment: &Commitment<'_>) -> bool {
        self.is_managed_by_caller(
            commitment.actor_issuer,
            commitment.actor_subject,
            commitment.source_manager.as_ref(),
        )
    }

    /// Whether the verified `issuer` and `subject`, with the source authority
    /// they presented, manage this claim.
    #[must_use]
    pub fn is_managed_by_caller(
        &self,
        issuer: &str,
        subject: &str,
        source_manager: Option<&SourceBoundManager>,
    ) -> bool {
        match &self.source_manager {
            Some(expected) => source_manager == Some(expected),
            None => self.is_owned_by(issuer, subject),
        }
    }

    /// Whether this claim holds its offering's terms still. This is the Rust
    /// twin of the sentence `apply_policy` selects on: publication refuses to
    /// change the service, location, mode or supply of an offering under a
    /// claim that answers true here, so for such a claim the current policy
    /// and the revision the claim names give the same terms. Under every
    /// other claim, a closed one or a hold already past its expiry, the
    /// offering is free to move and only the revision the claim names still
    /// describes what was committed.
    #[must_use]
    pub fn pins_its_offering(&self, now: DateTime<Utc>) -> bool {
        self.state == ClaimState::Active
            && match self.kind {
                LedgerKind::Booking | LedgerKind::Window => true,
                LedgerKind::Hold => self.hold_expires_at.is_some_and(|expiry| expiry > now),
            }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimState {
    Active,
    Released,
    Cancelled,
    Consumed,
    Expired,
}

impl ClaimState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Released => "released",
            Self::Cancelled => "cancelled",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
        }
    }
}

/// The caller-side facts every commitment carries. `now` is observed once
/// per request and used for every decision the caller reads inside it, so
/// a transaction never mixes two observations of the time it answers with.
/// Authorization currency and transfer of a hold are the two deliberate
/// exceptions. The grant's expiry is re-checked against a fresh observation
/// taken inside the transaction, after every wait and immediately before the
/// final write. A hold's expiry is re-checked after its supply anchor is
/// locked, so capacity another transaction reclaimed after expiry cannot also
/// be transferred into an appointment by an older confirmation request.
pub struct Commitment<'c> {
    pub now: DateTime<Utc>,
    /// The revision of the policy this process evaluated, not the stored
    /// current one: the capacity transaction verifies the two still agree
    /// before it commits, so a claim never carries a revision that names
    /// rules it was not evaluated under.
    pub policy_revision: i64,
    /// The records revision the request resolved its supply under. A
    /// wholesale records replacement increments it; a transaction whose
    /// resolved facts are older than the stored revision is refused.
    pub facts_revision: i64,
    /// The pseudonymized actor reference history and audit carry.
    pub actor: &'c str,
    /// The verified token issuer and subject: the owner of every claim this
    /// commitment writes or acts on, and the raw caller of its idempotency
    /// attempt while that attempt's receipt is retained.
    pub actor_issuer: &'c str,
    pub actor_subject: &'c str,
    /// The exact fresh source authority presented for this operation, or none
    /// when the verified actor manages the claim directly.
    pub source_manager: Option<SourceBoundManager>,
    pub idempotency_key: &'c str,
    /// The idempotent hash of the request payload.
    pub request_hash: &'c str,
    pub attempt_expires_at: DateTime<Utc>,
    /// The task grant's `exp`, re-checked inside the capacity transaction.
    pub grant_exp_unix: Option<u64>,
    pub hooks: Option<&'c ActivatedHooks>,
}

impl Commitment<'_> {
    /// The digest this commitment's idempotency attempt is stored and found
    /// under for `scope`.
    fn key_reference(&self, scope: &str) -> String {
        attempt_key_reference(
            self.actor_issuer,
            self.actor_subject,
            scope,
            self.idempotency_key,
        )
    }
}

/// The policy-resolved window a single-supply admission runs against. An
/// exact-time admission commits as bundle lines ([`BundleSupplyLine`]).
pub struct SupplyContext<'p> {
    pub window: &'p registry_booking_core::PublishedWindow,
    pub lead_time_minutes: u32,
    pub horizon_days: u32,
    pub channels: &'p [registry_booking_core::Channel],
    pub open: &'p [CalendarInterval],
    pub closures: &'p [CalendarInterval],
}

/// One policy-resolved exact-time requirement in a logical reservation.
/// Every line is built from one facts revision and passed to one transaction.
pub struct BundleSupplyLine<'p> {
    pub requirement_id: String,
    pub offering: &'p registry_booking_core::OfferingPolicy,
    pub exact: &'p registry_booking_core::ExactTimeOffering,
    pub members: &'p [PoolMember],
    pub open: &'p [CalendarInterval],
    pub closures: &'p [CalendarInterval],
    pub resource: Option<&'p str>,
    pub stored_resource: bool,
    pub units: u32,
}

/// The policy-resolved supply one capacity commitment places its claim on:
/// one window offering, or every line of an exact-time bundle.
#[derive(Clone, Copy)]
pub enum CommitSupply<'p> {
    Single {
        offering: &'p registry_booking_core::OfferingPolicy,
        supply: &'p SupplyContext<'p>,
    },
    Bundle(&'p [BundleSupplyLine<'p>]),
}

const MAXIMUM_CAPACITY_SNAPSHOT_ROWS: usize = 4_096;

struct NewClaimAllocation<'p> {
    requirement: &'p str,
    offering: &'p str,
    operational_service: &'p str,
    operational_location: &'p str,
    anchor_id: &'p str,
    resource_id: &'p str,
    occupied_start: DateTime<Utc>,
    occupied_end: DateTime<Utc>,
    units: u32,
}

/// What one committed operation produced.
#[derive(Clone, Debug)]
pub enum CommitOutcome {
    Booking(ClaimRow),
    Attendance(crate::attendance::AttendanceObservation),
    Hold(ClaimRow),
    Cancelled(ClaimRow),
    Released,
    /// A stored attempt answered instead: replay its receipt exactly.
    Replay {
        status_code: u16,
        receipt: Value,
    },
}

/// What resolving a stored attempt decided.
enum ReplayOutcome {
    Replay {
        status_code: u16,
        receipt: Value,
    },
    /// The key is being misused, or its receipt has been erased past
    /// retention. Either way this request does not proceed to a commitment.
    Refused(CommitError),
}

#[derive(Debug, Error)]
pub enum CommitError {
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A statement inside the capacity transaction itself failed.
    #[error("the Booking query failed")]
    Query(#[from] tokio_postgres::Error),
    #[error("the Booking hook event could not be captured")]
    Hooks(#[from] HookCaptureError),
    #[error("the admission was refused")]
    Refused(#[from] AdmissionRefusal),
    #[error("the idempotency key was reused with a different request")]
    KeyReused,
    #[error("the stored response for this idempotency key has expired")]
    KeyExpired,
    #[error("the caller holds more active holds than the hold policy allows")]
    HoldCeiling,
    /// The target is not the caller's to change: another caller holds it, or
    /// its source manager differs.
    #[error("the target is not managed by this caller")]
    Unauthorized,
    /// The appointment is absent or not in a state that takes attendance.
    /// The caller may own it, so this is no ownership decision.
    #[error("the appointment does not take attendance")]
    NotAttendable,
    /// The task grant, or the access token that carried it, lapsed before the
    /// commitment.
    #[error("the task grant lapsed before the commitment")]
    GrantLapsed,
    #[error("the observed revision does not match the current revision")]
    RevisionMismatch,
    #[error("the attendance observation time is in the future")]
    ObservationInFuture,
    #[error("the cancellation cutoff has passed")]
    CutoffPassed,
    /// The environment records were replaced after this request resolved
    /// its supply. Nothing was decided; the caller retries against the
    /// current records.
    #[error("the environment records were replaced while the request was in flight")]
    FactsStale,
    /// The policy was published after this process loaded the one it serves,
    /// so it cannot tell whether a held offering changed. Nothing was
    /// decided; the caller retries, and a process that serves the current
    /// policy answers.
    #[error("the policy was replaced under a hold confirmation in this process")]
    PolicyStale,
    /// The capacity transaction's `COMMIT` was not acknowledged and reading
    /// its status back failed, so whether it took effect is unknown. A retry
    /// under the same idempotency key replays its receipt if it did.
    #[error("the capacity commit was not acknowledged and its outcome is unknown")]
    Unacknowledged,
}

/// One due or delivered outbox intent.
#[derive(Clone, Debug)]
pub struct OutboxRow {
    /// The product namespace captured when this intent was committed.
    pub event_product: String,
    pub outbox_id: Uuid,
    pub purpose: String,
    pub claim_id: Uuid,
    pub appointment_revision: i64,
    pub due_at: DateTime<Utc>,
    pub payload: Value,
}

/// One delivery intent the dispatcher will carry no further, as an operator reads
/// it. The delivery state is what separates the two ways that happens: `local`
/// is a deployment that declares no destination, and `failed` is a destination
/// that refused the intent outright or failed every attempt the policy
/// allowed.
#[derive(Clone, Debug)]
pub struct UndeliveredIntent {
    pub outbox_id: Uuid,
    pub purpose: String,
    pub claim_id: Uuid,
    pub appointment_revision: i64,
    pub due_at: DateTime<Utc>,
    pub delivery_state: String,
    pub attempts: i32,
    pub payload: Value,
}

impl PostgresStore {
    /// A runtime request pool of the default size
    /// (`database.pool.maximumConnections` omitted).
    pub fn connect_runtime(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_runtime_pooled(config, None, secrets, witness)
    }

    /// A runtime request pool sized by `database.pool`, with bounded
    /// PostgreSQL session timeouts on every connection.
    pub fn connect_runtime_pooled(
        config: &DatabaseConfig,
        pool: Option<&DatabasePoolConfig>,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            witness,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &config.runtime_url_ref,
            PoolRole::Runtime {
                maximum_connections: DatabasePoolConfig::effective_maximum_connections(pool),
            },
        )
    }

    /// A small pool on the migration credential for migration, activation,
    /// and operator imports. Its connections carry socket bounds only.
    pub fn connect_migration(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StoreError> {
        Self::connect_reference(
            config,
            secrets,
            witness,
            registry_platform_config::DatabaseMember::MigrationUrl,
            &config.migration_url_ref,
            PoolRole::Migration,
        )
    }

    fn connect_reference(
        config: &DatabaseConfig,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
        member: registry_platform_config::DatabaseMember,
        reference: &str,
        role: PoolRole,
    ) -> Result<Self, StoreError> {
        let protected = secrets.resolve(reference).map_err(|error| {
            StoreError::SecretConfiguration(describe_secret_failure(
                &format!("database.{member}"),
                reference,
                &error,
            ))
        })?;
        let url = std::str::from_utf8(protected.expose_secret())
            .map_err(|_| StoreError::Configuration)?;
        let (mut postgres, verified_tls) = driver_config(
            config,
            url,
            witness,
            member,
            &registry_platform_config::resolve_database_host,
        )?;
        role.bound_sessions(&mut postgres);
        let manager_config = ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        };
        let manager = if verified_tls {
            let connector = tls_connector(config, secrets)?;
            Manager::from_config(postgres, connector, manager_config)
        } else {
            Manager::from_config(postgres, tokio_postgres::NoTls, manager_config)
        };
        let pool = Pool::builder(manager)
            .max_size(role.maximum_connections())
            .wait_timeout(Some(Duration::from_secs(5)))
            .create_timeout(Some(Duration::from_secs(5)))
            .recycle_timeout(Some(Duration::from_secs(5)))
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|_| StoreError::Configuration)?;
        Ok(Self {
            pool,
            clock: system_clock(),
            busy_source_bindings: Arc::default(),
            #[cfg(feature = "postgres-test")]
            lose_acknowledgment: Arc::default(),
            #[cfg(feature = "postgres-test")]
            fail_read_back: Arc::default(),
            #[cfg(feature = "postgres-test")]
            pause_operational_page: Arc::default(),
            #[cfg(feature = "postgres-test")]
            operational_page_paused: Arc::default(),
            #[cfg(feature = "postgres-test")]
            resume_operational_page: Arc::default(),
            #[cfg(feature = "postgres-test")]
            read_back_interleave: Arc::default(),
            #[cfg(feature = "postgres-test")]
            held_witness_lock: Arc::default(),
        })
    }

    async fn client(&self) -> Result<deadpool_postgres::Client, StoreError> {
        self.pool.get().await.map_err(StoreError::Pool)
    }

    pub(crate) async fn hook_delivery_client(
        &self,
    ) -> Result<deadpool_postgres::Client, StoreError> {
        self.client().await
    }

    /// How many reminder and notice intents wait in each outbox state, and
    /// how long the oldest pending one has been eligible for pickup on the
    /// database clock. An intent that is waiting out a retry back-off is not
    /// eligible, so it is left out, and a retried intent is measured from the
    /// end of its back-off. The read runs under the scrape `deadline`, which
    /// the server enforces, and a failure returns its error class alone.
    pub async fn outbox_depth(&self, deadline: ScrapeDeadline) -> Result<QueueDepth, String> {
        self.queue_depth(
            "SELECT state, count(*) FROM scheduling_outbox GROUP BY state",
            "SELECT COALESCE(floor(extract(epoch FROM greatest(\
               transaction_timestamp() - min(next_attempt_at), interval '0'\
             ))), 0)::bigint \
             FROM scheduling_outbox \
             WHERE state = 'pending' AND next_attempt_at <= transaction_timestamp()",
            &[],
            deadline,
        )
        .await
    }

    /// How many observer-hook deliveries wait in each delivery state, and
    /// how long ago the oldest pending one's event was captured, at `now`.
    pub async fn hook_delivery_depth(
        &self,
        now: DateTime<Utc>,
        deadline: ScrapeDeadline,
    ) -> Result<QueueDepth, String> {
        self.queue_depth(
            "SELECT state, count(*) FROM registry_webhook_delivery_state GROUP BY state",
            "SELECT COALESCE(floor(extract(epoch FROM greatest(\
               $1::timestamptz - min(o.created_at), interval '0'\
             ))), 0)::bigint \
             FROM registry_webhook_delivery_state s \
             JOIN registry_outbox o USING (event_id) WHERE s.state = 'pending'",
            &[&now],
            deadline,
        )
        .await
    }

    async fn queue_depth(
        &self,
        counts: &str,
        oldest_age_seconds: &str,
        oldest_params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
        deadline: ScrapeDeadline,
    ) -> Result<QueueDepth, String> {
        let class = |error: tokio_postgres::Error| {
            sample_error_class(
                error.code().map(tokio_postgres::error::SqlState::code),
                error.is_closed(),
            )
        };
        let mut client = self.client().await.map_err(|_| CLASS_POOL.to_owned())?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(class)?;
        // The server cancels a query that outlasts the time left, which
        // dropping the client's future would not.
        let milliseconds = deadline
            .statement_timeout_milliseconds()
            .ok_or_else(|| CLASS_NO_TIME_LEFT.to_owned())?;
        transaction
            .batch_execute(&format!("SET LOCAL statement_timeout = {milliseconds}"))
            .await
            .map_err(class)?;
        let mut by_state = Vec::new();
        for row in transaction.query(counts, &[]).await.map_err(class)? {
            by_state.push((
                row.try_get::<_, String>(0).map_err(class)?,
                row.try_get::<_, i64>(1).map_err(class)?,
            ));
        }
        let oldest_pending_age_seconds: i64 = transaction
            .query_one(oldest_age_seconds, oldest_params)
            .await
            .map_err(class)?
            .try_get(0)
            .map_err(class)?;
        transaction.commit().await.map_err(class)?;
        Ok(QueueDepth {
            by_state,
            oldest_pending_age_seconds,
        })
    }

    /// The schema this store's connections work in.
    pub async fn schema_name(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        current_schema_in(&**client).await
    }

    /// Apply every pending schema migration in one transaction, serialized on
    /// the migration lock. `bookingctl apply` runs the same migrations
    /// inside its activation transaction; this entry point serves the
    /// database suites that provision a schema without activating a package.
    pub async fn migrate(&self) -> Result<Vec<i64>, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        transaction
            .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await?;
        let applied = apply_migrations_in(&transaction).await?;
        transaction.commit().await?;
        Ok(applied)
    }

    /// The schema versions this database holds and the ones this release
    /// would still apply.
    pub async fn schema_state(&self) -> Result<SchemaState, StoreError> {
        let client = self.client().await?;
        schema_state_in(&**client).await
    }

    /// Refuse a database whose schema is not exactly this release's.
    pub async fn ready(&self) -> Result<(), StoreError> {
        let client = self.client().await?;
        if let Some(schema) = activation::unreadable_ledger_in(&**client).await? {
            return Err(StoreError::LedgerUnreadable { schema });
        }
        let state = schema_state_in(&**client).await?;
        state.check()?;
        if state.pending.is_empty() {
            Ok(())
        } else {
            Err(StoreError::SchemaPending {
                pending: state.pending,
            })
        }
    }

    /// Adopt this database for one deployment identity. A fresh database
    /// carries the empty id the migration seeds; the first adopt claims it
    /// for the policy's project id, an adopt under the same id again is a
    /// no-op, and an adopt under a different id is refused: two deployments
    /// never share one database silently.
    pub async fn adopt(&self, project_id: &str) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        let row = transaction
            .query_one(
                "SELECT scheduling_id FROM scheduling_meta WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        let stored: String = row.get(0);
        if stored.is_empty() {
            transaction
                .execute(
                    "UPDATE scheduling_meta SET scheduling_id=$1, updated_at=now() WHERE singleton",
                    &[&project_id],
                )
                .await?;
        } else if stored != project_id {
            return Err(StoreError::Corrupt);
        }
        transaction.commit().await?;
        Ok(())
    }

    /// The deployment identity and current policy revision.
    pub async fn booking_meta(&self) -> Result<(String, i64, String), StoreError> {
        let client = self.client().await?;
        let row = client
            .query_one(
                "SELECT scheduling_id, policy_revision, policy_digest FROM scheduling_meta WHERE singleton",
                &[],
            )
            .await?;
        Ok((
            row.get::<_, String>(0),
            row.get::<_, i64>(1),
            row.get::<_, String>(2),
        ))
    }

    /// Publish a policy after proving it does not strand standing commitments
    /// or move their offering to different supply. Re-applying the same digest
    /// remains a no-op for the revision.
    ///
    /// Lock order, load-bearing: policy publication takes every existing
    /// supply anchor in order before `scheduling_meta`, the same order as the
    /// records swap. Capacity transactions take one anchor and then the meta
    /// row, so an older runtime cannot add a commitment between this method's
    /// impact assessment and publication.
    pub async fn apply_policy(
        &self,
        project_id: &str,
        policy_digest: &str,
        pool_ids: &[String],
        policy: &BookingPolicy,
    ) -> Result<i64, StoreError> {
        if policy.policy_digest() != policy_digest {
            return Err(StoreError::Corrupt);
        }
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        lock_publication(&transaction).await?;
        let stored_id: String = transaction
            .query_one(
                "SELECT scheduling_id FROM scheduling_meta WHERE singleton",
                &[],
            )
            .await?
            .get(0);
        if stored_id != project_id {
            return Err(StoreError::Corrupt);
        }
        let publication =
            check_policy_publication(&transaction, self.observed_now(), policy).await?;
        let revision = publish_policy(&transaction, &publication, policy, pool_ids).await?;
        transaction.commit().await?;
        Ok(revision)
    }

    /// The environment records an admission runs against, with the records
    /// revision they were read under. The whole read shares one repeatable
    /// snapshot, so no records replacement can land between the members and
    /// the exceptions and hand a caller a torn combination; the revision
    /// travels with the facts into the capacity transaction, which refuses
    /// to commit against records a replacement has since superseded.
    pub async fn facts(&self) -> Result<(BookingFacts, i64), StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        transaction
            .batch_execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await?;
        let revision: i64 = transaction
            .query_one(
                "SELECT facts_revision FROM scheduling_meta WHERE singleton",
                &[],
            )
            .await?
            .get(0);
        let locations = transaction
            .query(
                "SELECT location_id, timezone FROM scheduling_locations",
                &[],
            )
            .await?;
        let members = transaction
            .query(
                "SELECT resource_id, pool_id, capabilities, available, capacity_units, availability \
                 FROM scheduling_pool_members ORDER BY pool_id, resource_id",
                &[],
            )
            .await?;
        let pools = transaction
            .query("SELECT pool_id FROM scheduling_pools ORDER BY pool_id", &[])
            .await?;
        let windows = transaction
            .query(
                "SELECT window_record FROM scheduling_windows ORDER BY window_id",
                &[],
            )
            .await?;
        let exceptions = transaction
            .query(
                "SELECT exception_id, location, kind, date::text, start_time, end_time, \
                 reopens, authority FROM scheduling_exceptions",
                &[],
            )
            .await?;

        let windows = windows
            .iter()
            .map(|row| {
                serde_json::from_value::<registry_booking_core::PublishedWindow>(row.get(0))
                    .map_err(|_| StoreError::Corrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let pool_ids: Vec<String> = pools.iter().map(|pool| pool.get(0)).collect();
        let parsed_members = members
            .iter()
            .map(|member| {
                Ok((
                    member.get::<_, String>(1),
                    registry_booking_core::PoolMember {
                        resource_id: member.get(0),
                        capabilities: member.get(2),
                        available: member.get(3),
                        capacity_units: u32::try_from(member.get::<_, i32>(4))
                            .map_err(|_| StoreError::Corrupt)?,
                        availability: member
                            .get::<_, Option<Value>>(5)
                            .map(serde_json::from_value)
                            .transpose()
                            .map_err(|_| StoreError::Corrupt)?,
                    },
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let facts = BookingFacts {
            locations: locations
                .iter()
                .map(|row| registry_booking_core::LocationRecord {
                    id: row.get(0),
                    timezone: row.get(1),
                })
                .collect(),
            pools: group_pool_members(pool_ids, parsed_members),
            windows,
            exceptions: exceptions
                .iter()
                .map(|row| registry_booking_core::CalendarExceptionRecord {
                    id: row.get(0),
                    location: row.get(1),
                    kind: match row.get::<_, String>(2).as_str() {
                        "closure" => registry_booking_core::ExceptionRecordKind::Closure,
                        _ => registry_booking_core::ExceptionRecordKind::Opening,
                    },
                    date: row.get(3),
                    start_time: row.get(4),
                    end_time: row.get(5),
                    reopens: row.get(6),
                    authority: row.get(7),
                })
                .collect(),
        };
        Ok((facts, revision))
    }

    /// Replace the environment records wholesale. This is the operator
    /// tooling path (`bookingctl records apply`): one attributable write
    /// that swaps locations, pools, members, windows, and exceptions atomically.
    pub async fn replace_facts(
        &self,
        project_id: &str,
        facts: &BookingFacts,
    ) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        replace_facts_in_transaction(
            &transaction,
            project_id,
            facts,
            None,
            &self.busy_source_bindings,
        )
        .await?;
        // The swap takes every supply anchor, so its commit is read back
        // like a capacity commit when its acknowledgment is lost.
        let committed = self
            .commit_capacity(transaction, None, Witness::FactsRevision)
            .await;
        self.finish_publication(client, committed).await
    }

    /// Replace the environment records only while `expected` is the active
    /// package on this database. The ledger is read once the swap holds the
    /// supply anchors and the meta row, which an apply takes before it
    /// records its row, so an apply cannot activate another package between
    /// the check and the swap.
    pub async fn replace_active_facts(
        &self,
        project_id: &str,
        facts: &BookingFacts,
        expected: &ActivePackage<'_>,
    ) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        replace_facts_in_transaction(
            &transaction,
            project_id,
            facts,
            Some(expected),
            &self.busy_source_bindings,
        )
        .await?;
        let committed = self
            .commit_capacity(transaction, None, Witness::FactsRevision)
            .await;
        self.finish_publication(client, committed).await
    }

    /// Finish the commit of a transaction that held every supply anchor and
    /// no task grant, reading its status back like a capacity commit when the
    /// acknowledgment is lost.
    async fn finish_publication(
        &self,
        client: deadpool_postgres::Client,
        committed: Result<CapacityCommit, CommitError>,
    ) -> Result<(), StoreError> {
        match self.finish_commit(client, committed).await {
            Ok(()) => Ok(()),
            Err(CommitError::Store(error)) => Err(error),
            Err(CommitError::Query(error)) => Err(error.into()),
            Err(CommitError::Unacknowledged) => Err(StoreError::Unacknowledged),
            Err(other) => unreachable!(
                "a capacity commit only fails as a query or unacknowledged, not {other}"
            ),
        }
    }

    /// Mint a listing cursor.
    pub async fn insert_cursor(
        &self,
        cursor_id: Uuid,
        context: &str,
        position: Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO scheduling_cursors(cursor_id, context, position, expires_at) \
                 VALUES($1,$2,$3,$4)",
                &[&cursor_id, &context, &position, &expires_at],
            )
            .await?;
        Ok(())
    }

    /// Resolve one listing cursor by id.
    pub async fn cursor(&self, cursor_id: Uuid) -> Result<Option<Value>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT context, position, expires_at FROM scheduling_cursors WHERE cursor_id=$1",
                &[&cursor_id],
            )
            .await?;
        Ok(row.map(|row| {
            json!({
                "context": row.get::<_, String>(0),
                "position": row.get::<_, Value>(1),
                "expiresAt": row.get::<_, DateTime<Utc>>(2),
            })
        }))
    }

    /// One appointment or hold claim by id.
    pub async fn claim(&self, claim_id: Uuid) -> Result<Option<ClaimRow>, StoreError> {
        let client = self.client().await?;
        let row = client.query_opt(SELECT_CLAIM, &[&claim_id]).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut claims = vec![map_claim_row(row)?];
        load_claim_allocations(&client, &mut claims).await?;
        Ok(claims.pop())
    }

    /// Appointments owned by the verified `issuer` and `subject` that carry
    /// exactly the requested opaque reference, ordered by identifier for
    /// stable cursor paging.
    pub async fn list_appointments_by_external_reference(
        &self,
        issuer: &str,
        subject: &str,
        reference: &ExternalReference,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<ClaimRow>, StoreError> {
        let client = self.client().await?;
        let reference = serde_json::to_value([reference]).map_err(|_| StoreError::Corrupt)?;
        let rows = client
            .query(
                "SELECT claim_id, kind, state, offering, supply_id, channel, \
                 displayed_start, displayed_end, occupied_start, occupied_end, units, duplicate_key, \
                 external_references, hold_expires_at, revision, policy_revision, actor, reason, \
                 created_at, closed_at, owner_issuer, owner_subject, recipient_count, attendee_count, \
                 party_references, manager_source_issuer, manager_subject FROM scheduling_claims \
                 WHERE kind='booking' AND owner_issuer=$1 AND owner_subject=$2 \
                   AND manager_source_issuer IS NULL \
                   AND external_references @> $3::jsonb \
                   AND ($4::uuid IS NULL OR claim_id > $4) \
                 ORDER BY claim_id LIMIT $5",
                &[&issuer, &subject, &reference, &after_id, &limit],
            )
            .await?;
        let mut claims = rows
            .into_iter()
            .map(map_claim_row)
            .collect::<Result<Vec<_>, _>>()?;
        load_claim_allocations(&client, &mut claims).await?;
        Ok(claims)
    }

    /// The offering as the policy revision `policy_revision` published it.
    ///
    /// Every claim names the revision it was committed under, and every
    /// published revision retains its document. Publication may retire an
    /// offering once no claim on it is live, so the close that retired it has
    /// a receipt the current policy can no longer describe: the terms that
    /// governed the claim are read from the revision that governed it.
    pub async fn retained_offering(
        &self,
        policy_revision: i64,
        offering: &str,
    ) -> Result<Option<registry_booking_core::OfferingPolicy>, StoreError> {
        let client = self.client().await?;
        Ok(retained_revision(&client, policy_revision)
            .await?
            .and_then(|policy| policy.offering(offering).cloned()))
    }

    /// The history of one claim, newest first, bounded by the listing limit.
    /// A page resumes strictly before the (occurred_at, event_id) pair its
    /// last row carries, so two events sharing an instant still page
    /// deterministically.
    pub async fn claim_history(
        &self,
        claim_id: Uuid,
        before: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<Value>, StoreError> {
        let (before_at, before_id) = match before {
            Some((at, id)) => (Some(at), Some(id)),
            None => (None, None),
        };
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT event_id, revision, kind, occurred_at, actor, detail \
                 FROM scheduling_history WHERE claim_id=$1 \
                   AND ($3::timestamptz IS NULL OR (occurred_at, event_id) < ($3::timestamptz, $4::uuid)) \
                 ORDER BY occurred_at DESC, event_id DESC LIMIT $2",
                &[&claim_id, &limit, &before_at, &before_id],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| {
                json!({
                    "eventId": row.get::<_, Uuid>(0),
                    "revision": row.get::<_, i64>(1),
                    "kind": row.get::<_, String>(2),
                    "occurredAt": row.get::<_, DateTime<Utc>>(3),
                    "actor": row.get::<_, String>(4),
                    "detail": row.get::<_, Value>(5),
                })
            })
            .collect())
    }

    /// List pool members page-wise, resuming after `after_id`.
    pub async fn list_resources(
        &self,
        after_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, String, Vec<String>, bool, u32)>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT resource_id, pool_id, capabilities, available, capacity_units \
                 FROM scheduling_pool_members \
                 WHERE ($1::text IS NULL OR resource_id > $1) \
                 ORDER BY resource_id LIMIT $2",
                &[&after_id, &limit],
            )
            .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get(0),
                    row.get(1),
                    row.get(2),
                    row.get(3),
                    u32::try_from(row.get::<_, i32>(4)).map_err(|_| StoreError::Corrupt)?,
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()
    }

    /// List locations page-wise, resuming after `after_id`.
    pub async fn list_locations(
        &self,
        after_id: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT location_id, timezone FROM scheduling_locations \
                 WHERE ($1::text IS NULL OR location_id > $1) \
                 ORDER BY location_id LIMIT $2",
                &[&after_id, &limit],
            )
            .await?;
        Ok(rows.iter().map(|row| (row.get(0), row.get(1))).collect())
    }

    /// A read-only member snapshot for availability and explain. No lock:
    /// nothing here commits, so committed rows are read as they stand.
    pub async fn member_snapshot(
        &self,
        members: &[String],
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<LedgerSnapshot, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(CONSUMING_CLAUSES, &[&members, &from, &to, &now])
            .await?;
        let mut snapshot = snapshot_from_rows(rows);
        source_busy::append_busy_search_blocks(
            &client,
            &self.busy_source_bindings,
            members,
            from,
            to,
            now,
            &mut snapshot,
        )
        .await
        .map_err(source_busy::as_store_error)?;
        Ok(snapshot)
    }

    /// A bounded read-only snapshot for atomic capacity preview. Unlike a
    /// commitment it acquires no allocation locks and therefore promises
    /// advice at the observed instant, not a reservation.
    pub async fn bundle_preview_snapshot(
        &self,
        members: &[String],
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<LedgerSnapshot, StoreError> {
        let client = self.client().await?;
        let limit =
            i64::try_from(MAXIMUM_CAPACITY_SNAPSHOT_ROWS + 1).map_err(|_| StoreError::Corrupt)?;
        let rows = client
            .query(
                "SELECT c.claim_id, a.offering, a.resource_id, c.kind, c.channel, \
             a.occupied_start, a.occupied_end, a.units, c.duplicate_key, c.hold_expires_at \
             FROM scheduling_claim_allocations AS a \
             JOIN scheduling_claims AS c ON c.claim_id=a.claim_id \
             WHERE c.state='active' \
               AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > $4)) \
               AND a.resource_id=ANY($1) \
               AND a.occupied_start < $3 AND $2 < a.occupied_end \
             ORDER BY a.occupied_start, a.claim_id, a.resource_id LIMIT $5",
                &[&members, &from, &to, &now, &limit],
            )
            .await?;
        if rows.len() > MAXIMUM_CAPACITY_SNAPSHOT_ROWS {
            return Err(StoreError::CapacitySnapshotTooLarge);
        }
        let mut snapshot = snapshot_from_rows(rows);
        source_busy::append_busy_search_blocks(
            &client,
            &self.busy_source_bindings,
            members,
            from,
            to,
            now,
            &mut snapshot,
        )
        .await
        .map_err(source_busy::as_store_error)?;
        Ok(snapshot)
    }

    /// A read-only window snapshot for availability and explain.
    pub async fn window_snapshot(
        &self,
        window_id: &str,
        now: DateTime<Utc>,
    ) -> Result<LedgerSnapshot, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT claim_id, offering, supply_id, kind, channel, occupied_start, occupied_end, \
                 units, duplicate_key, hold_expires_at \
                 FROM scheduling_claims \
                 WHERE state='active' \
                   AND (kind='booking' OR (kind='hold' AND hold_expires_at > $2)) \
                   AND supply_id = $1 \
                 ORDER BY occupied_start",
                &[&window_id, &now],
            )
            .await?;
        Ok(snapshot_from_rows(rows))
    }

    /// A read-only batch of window snapshots for availability and explain,
    /// keyed by window supply identifier. An empty slice returns an empty map
    /// without touching the database.
    pub async fn window_snapshots(
        &self,
        window_ids: &[String],
        now: DateTime<Utc>,
    ) -> Result<HashMap<String, LedgerSnapshot>, StoreError> {
        if window_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT claim_id, offering, supply_id, kind, channel, occupied_start, occupied_end, \
                 units, duplicate_key, hold_expires_at \
                 FROM scheduling_claims \
                 WHERE state='active' \
                   AND (kind='booking' OR (kind='hold' AND hold_expires_at > $2)) \
                   AND supply_id = ANY($1) \
                 ORDER BY supply_id, occupied_start",
                &[&window_ids, &now],
            )
            .await?;
        Ok(snapshots_by_supply(snapshot_from_rows(rows).claims))
    }

    /// Mint a hold through the full capacity transaction.
    pub async fn create_hold(
        &self,
        supply: &CommitSupply<'_>,
        request: &registry_booking_core::AdmissionRequest,
        ttl_minutes: u32,
        max_per_caller: u32,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let primary = supply.primary()?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, "hold:create").await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let locked = lock_commitment(
            &transaction,
            supply,
            Some(request),
            request.duplicate_key.as_deref(),
            ClaimLock::CallerHolds { max_per_caller },
            &commitment,
            &self.busy_source_bindings,
        )
        .await?;
        let placement = supply.evaluate(request, &locked.snapshot, &commitment, None)?;
        // One observation of the store's clock, after the supply and caller
        // locks and immediately before the hold is written: the grant must
        // still stand at the instant this transaction decides, and the hold's
        // time to live starts at that same instant, so a create that waited
        // on either lock still hands its caller the whole authored TTL.
        let decided_at = self.observed_now();
        check_grant_current_at(&commitment, decided_at)?;
        let expires_at = decided_at
            .checked_add_signed(TimeDelta::minutes(i64::from(ttl_minutes)))
            .ok_or(AdmissionRefusal::ScheduleUnpublished)?;
        let mut claim = transaction
            .insert_claim(&placement.new_claim(
                LedgerKind::Hold,
                primary,
                request,
                Some(expires_at),
                &commitment,
            ))
            .await?;
        placement
            .insert_allocations(&transaction, &mut claim)
            .await?;
        transaction
            .insert_history(
                claim.claim_id,
                1,
                "held",
                commitment.now,
                commitment.actor,
                with_allocations(
                    json!({"expiresAt": expires_at, "offering": placement.offering}),
                    placement.documents(),
                ),
            )
            .await?;
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                "hold:create",
                AttemptState::Completed,
                201,
                claim_receipt(
                    "hold",
                    &claim,
                    supply.resource_is_member(),
                    commitment.policy_revision,
                ),
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Hold(claim))
    }

    /// Create an appointment directly, with every physical allocation of a
    /// bundle, through the full capacity transaction.
    pub async fn create_appointment(
        &self,
        supply: &CommitSupply<'_>,
        request: &registry_booking_core::AdmissionRequest,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let primary = supply.primary()?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) =
            open_commitment(&transaction, &commitment, "appointment:create").await?
        {
            transaction.commit().await?;
            return Ok(replay);
        }
        let locked = lock_commitment(
            &transaction,
            supply,
            Some(request),
            request.duplicate_key.as_deref(),
            ClaimLock::NoClaim,
            &commitment,
            &self.busy_source_bindings,
        )
        .await?;
        let placement = supply.evaluate(request, &locked.snapshot, &commitment, None)?;
        self.recheck_grant(&commitment)?;
        let mut claim = transaction
            .insert_claim(&placement.new_claim(
                LedgerKind::Booking,
                primary,
                request,
                None,
                &commitment,
            ))
            .await?;
        placement
            .insert_allocations(&transaction, &mut claim)
            .await?;
        transaction
            .insert_history(
                claim.claim_id,
                1,
                "confirmed",
                commitment.now,
                commitment.actor,
                with_allocations(
                    json!({"offering": placement.offering, "start": placement.start}),
                    placement.documents(),
                ),
            )
            .await?;
        announce_booking(&transaction, &claim, primary, &commitment).await?;
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                "appointment:create",
                AttemptState::Completed,
                201,
                claim_receipt(
                    "booking",
                    &claim,
                    supply.resource_is_member(),
                    commitment.policy_revision,
                ),
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Booking(claim))
    }

    /// Confirm a held allocation: the hold converts to an appointment in one
    /// transaction, preserving every exact resource assignment. The hold's
    /// own allocation is the reservation; the confirm re-checks expiry, that
    /// every offering the hold uses is still published as it was held, and
    /// the grant, then consumes the hold and writes the booking beside it
    /// under the current policy revision. A bundle confirmation carries the
    /// admission request its hold's allocations are checked under; a
    /// single-supply confirmation carries none.
    pub async fn confirm_hold(
        &self,
        hold_id: Uuid,
        supply: &CommitSupply<'_>,
        request: Option<&registry_booking_core::AdmissionRequest>,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let scope = format!("hold:{hold_id}:confirm");
        let primary = supply.primary()?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, &scope).await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let hold_duplicate_key = if request.is_none() && supply.has_duplicate_active_key() {
            transaction
                .query_opt(
                    "SELECT duplicate_key FROM scheduling_claims WHERE claim_id=$1 AND kind='hold'",
                    &[&hold_id],
                )
                .await
                .map_err(StoreError::from)?
                .and_then(|row| row.get::<_, Option<String>>(0))
        } else {
            None
        };
        let duplicate_key = request
            .and_then(|req| req.duplicate_key.as_deref())
            .or(hold_duplicate_key.as_deref());
        let locked = lock_commitment(
            &transaction,
            supply,
            request,
            duplicate_key,
            ClaimLock::Hold(hold_id),
            &commitment,
            &self.busy_source_bindings,
        )
        .await?;
        let hold = locked.claim.ok_or(StoreError::Corrupt)?;
        // A confirmation request may have entered while the hold was live but
        // reached this anchor after its capacity was reclaimed. Re-read the
        // clock only after taking the anchor: accepting the older request time
        // here could transfer capacity that a later transaction already
        // booked. Other caller-visible decisions keep the request's single
        // clock observation.
        evaluate_hold_state(&hold_ledger_claim(&hold), self.observed_now())?;
        check_held_offerings(&transaction, supply, &hold, &commitment).await?;
        let placement = supply.confirm(&hold, request, &locked.snapshot, &commitment)?;
        self.recheck_grant(&commitment)?;
        let mut claim = transaction
            .insert_claim(&NewClaim {
                claim_id: Uuid::new_v4(),
                kind: LedgerKind::Booking,
                state: ClaimState::Active,
                offering: &placement.offering,
                operational_service: &primary.service,
                operational_location: &primary.location,
                operational_mode: primary.mode,
                supply_id: &placement.supply_id,
                channel: hold.channel.as_deref(),
                displayed_start: placement.start,
                displayed_end: placement.end,
                occupied_start: placement.occupied_start,
                occupied_end: placement.occupied_end,
                units: placement.units,
                party: hold.party,
                party_references: &hold.party_references,
                source_manager: hold.source_manager.as_ref(),
                duplicate_key: hold.duplicate_key.as_deref(),
                external_references: &hold.external_references,
                hold_expires_at: None,
                revision: 1,
                policy_revision: commitment.policy_revision,
                actor: commitment.actor,
                owner_issuer: commitment.actor_issuer,
                owner_subject: commitment.actor_subject,
                reason: None,
            })
            .await?;
        placement
            .insert_allocations(&transaction, &mut claim)
            .await?;
        if !transaction
            .close_claim(hold_id, ClaimState::Consumed, None, hold.revision)
            .await?
        {
            // The hold changed state between the read and this write; the
            // whole transaction, booking included, rolls back behind the
            // refusal.
            return Err(AdmissionRefusal::HoldReleased.into());
        }
        transaction
            .insert_history(
                claim.claim_id,
                1,
                "confirmed",
                commitment.now,
                commitment.actor,
                with_allocations(
                    json!({"confirmedFrom": hold_id, "start": claim.displayed_start}),
                    placement.documents(),
                ),
            )
            .await?;
        transaction
            .insert_history(
                hold_id,
                hold.revision + 1,
                "consumed",
                commitment.now,
                commitment.actor,
                json!({"appointment": claim.claim_id}),
            )
            .await?;
        announce_booking(&transaction, &claim, primary, &commitment).await?;
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                &scope,
                AttemptState::Completed,
                201,
                claim_receipt(
                    "booking",
                    &claim,
                    supply.resource_is_member(),
                    commitment.policy_revision,
                ),
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Booking(claim))
    }

    /// Answer the confirmation of a hold on an exact-time offering that
    /// carries no allocation rows. Every exact-time hold this runtime writes
    /// carries them, so such a hold is a window hold that ended before its
    /// offering was republished as exact time: it has nothing to place and
    /// nothing to consume. The transaction answers a stored attempt, then
    /// refuses on the guards [`Self::confirm_hold`] applies, in its order. It
    /// never books, so it does not read the held offering: any later policy
    /// revision refuses the hold. A hold that passes every guard is still
    /// live, an inconsistent ledger, and fails without writing.
    pub async fn confirm_unallocated_hold(
        &self,
        hold_id: Uuid,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let scope = format!("hold:{hold_id}:confirm");
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, &scope).await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let hold = managed_hold(&transaction, hold_id, &commitment).await?;
        guard_revisions(&transaction, &commitment, CommitError::PolicyStale).await?;
        evaluate_hold_state(&hold_ledger_claim(&hold), self.observed_now())?;
        if hold.policy_revision != commitment.policy_revision {
            return Err(AdmissionRefusal::PolicyChanged.into());
        }
        Err(StoreError::Corrupt.into())
    }

    /// Release a hold early.
    pub async fn release_hold(
        &self,
        hold_id: Uuid,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let scope = format!("hold:{hold_id}:release");
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, &scope).await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let hold = managed_hold(&transaction, hold_id, &commitment).await?;
        self.recheck_grant(&commitment)?;
        if !transaction
            .close_claim(hold_id, ClaimState::Released, None, hold.revision)
            .await?
        {
            return Err(AdmissionRefusal::HoldReleased.into());
        }
        transaction
            .insert_history(
                hold_id,
                hold.revision + 1,
                "released",
                commitment.now,
                commitment.actor,
                json!({}),
            )
            .await?;
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                &scope,
                AttemptState::Completed,
                204,
                Value::Null,
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Released)
    }

    /// Reschedule an appointment to a new time, keeping its identity. A
    /// bundle moves every exact allocation to the new interval; a refusal
    /// rolls back both the parent movement and the child replacement.
    pub async fn reschedule_appointment(
        &self,
        appointment_id: Uuid,
        supply: &CommitSupply<'_>,
        request: &registry_booking_core::AdmissionRequest,
        observed_revision: u64,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let scope = format!("appointment:{appointment_id}:reschedule");
        let primary = supply.primary()?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, &scope).await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let locked = lock_commitment(
            &transaction,
            supply,
            Some(request),
            request.duplicate_key.as_deref(),
            ClaimLock::Appointment(appointment_id),
            &commitment,
            &self.busy_source_bindings,
        )
        .await?;
        let appointment = locked.claim.ok_or(StoreError::Corrupt)?;
        // The policy guard wins over the revision guard: a caller whose
        // observed revision is also stale learns the policy moved first.
        if request.policy_revision != u64::try_from(commitment.policy_revision).unwrap_or(u64::MAX)
        {
            return Err(AdmissionRefusal::PolicyChanged.into());
        }
        if !appointment.is_managed_by(&commitment) {
            return Err(CommitError::Unauthorized);
        }
        if u64::try_from(appointment.revision) != Ok(observed_revision) {
            return Err(CommitError::RevisionMismatch);
        }
        // The window the appointment occupies now must be one this
        // transaction holds: a concurrent move between the read above and
        // the locks is answered as the revision race it is.
        if !supply.holds_claim_anchor(&locked.current_anchors, &appointment) {
            return Err(CommitError::RevisionMismatch);
        }
        // The appointment's own allocation is the exclusion: a reschedule
        // never competes with the booking it moves. It is read from the row
        // this transaction locked, never from the request.
        let own_claim_id = appointment.claim_id.to_string();
        let placement =
            supply.evaluate(request, &locked.snapshot, &commitment, Some(&own_claim_id))?;
        self.recheck_grant(&commitment)?;
        let next_revision = appointment.revision + 1;
        if !transaction
            .move_claim(
                &ClaimMove {
                    claim_id: appointment_id,
                    supply_id: &placement.supply_id,
                    displayed_start: placement.start,
                    displayed_end: placement.end,
                    occupied_start: placement.occupied_start,
                    occupied_end: placement.occupied_end,
                    channel: request.channel.as_deref(),
                    units: placement.units,
                    party: request.party,
                    policy_revision: commitment.policy_revision,
                    next_revision,
                },
                appointment.revision,
            )
            .await?
        {
            // A concurrent lifecycle writer moved the appointment first;
            // this transaction's whole decision rolls back behind the
            // refusal.
            return Err(CommitError::RevisionMismatch);
        }
        placement
            .replace_allocations(&transaction, appointment_id)
            .await?;
        let left_allocations = placement
            .documents()
            .map(|_| appointment.allocations.as_slice());
        transaction
            .insert_history(
                appointment_id,
                next_revision,
                "rescheduled",
                commitment.now,
                commitment.actor,
                json!({
                    "from": with_allocations(
                        json!({"start": appointment.displayed_start, "end": appointment.displayed_end}),
                        left_allocations,
                    ),
                    "to": with_allocations(
                        json!({"start": placement.start, "end": placement.end}),
                        placement.documents(),
                    ),
                }),
            )
            .await?;
        // A stale unsent reminder describes an appointment that no longer
        // exists in this form; it is cancelled here, and one a dispatcher
        // already holds is set aside at its send, never sent (INT-02).
        transaction.cancel_unsent_reminders(appointment_id).await?;
        let moved = ClaimRow {
            displayed_start: placement.start,
            displayed_end: placement.end,
            occupied_start: placement.occupied_start,
            occupied_end: placement.occupied_end,
            supply_id: placement.supply_id.clone(),
            channel: request.channel.clone(),
            units: placement.units,
            allocations: match placement.documents() {
                Some(documents) => documents.to_vec(),
                None => appointment.allocations.clone(),
            },
            party: request.party,
            revision: next_revision,
            policy_revision: commitment.policy_revision,
            ..appointment.clone()
        };
        mint_reminders(&transaction, &moved, primary, commitment.now).await?;
        transaction
            .insert_outbox(
                "change",
                appointment_id,
                next_revision,
                commitment.now,
                confirmation_payload(&moved, commitment.policy_revision),
            )
            .await?;
        if let Some(hooks) = commitment.hooks {
            hooks
                .capture(&transaction, APPOINTMENT_RESCHEDULED_TRIGGER, &moved)
                .await?;
        }
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                &scope,
                AttemptState::Completed,
                200,
                claim_receipt(
                    "booking",
                    &moved,
                    supply.resource_is_member(),
                    commitment.policy_revision,
                ),
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Booking(moved))
    }

    /// Cancel an appointment. Cancellation is a release of capacity: it is
    /// guarded by the observed revision and the cutoff, never by the policy
    /// revision, so an appointment is always cancellable under the policy
    /// that currently governs its offering.
    pub async fn cancel_appointment(
        &self,
        appointment_id: Uuid,
        observed_revision: u64,
        cancellation_cutoff_minutes: Option<u32>,
        resource_is_member: bool,
        reason: Option<&str>,
        commitment: Commitment<'_>,
    ) -> Result<CommitOutcome, CommitError> {
        let scope = format!("appointment:{appointment_id}:cancel");
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        if let Some(replay) = open_commitment(&transaction, &commitment, &scope).await? {
            transaction.commit().await?;
            return Ok(replay);
        }
        let appointment = transaction
            .claim_in_transaction(appointment_id)
            .await?
            .ok_or(AdmissionRefusal::HoldReleased)?;
        if appointment.kind != LedgerKind::Booking || appointment.state != ClaimState::Active {
            return Err(AdmissionRefusal::HoldReleased.into());
        }
        if !appointment.is_managed_by(&commitment) {
            return Err(CommitError::Unauthorized);
        }
        if u64::try_from(appointment.revision) != Ok(observed_revision) {
            return Err(CommitError::RevisionMismatch);
        }
        if let Some(cutoff) = cancellation_cutoff_minutes {
            let earliest_cancel_end = appointment
                .displayed_start
                .checked_sub_signed(TimeDelta::minutes(i64::from(cutoff)))
                .ok_or(CommitError::CutoffPassed)?;
            if commitment.now >= earliest_cancel_end {
                return Err(CommitError::CutoffPassed);
            }
        }
        self.recheck_grant(&commitment)?;
        let next_revision = appointment.revision + 1;
        if !transaction
            .close_claim(
                appointment_id,
                ClaimState::Cancelled,
                reason,
                appointment.revision,
            )
            .await?
        {
            // A concurrent lifecycle writer closed or moved the appointment
            // first; nothing this transaction decided stands.
            return Err(CommitError::RevisionMismatch);
        }
        transaction
            .insert_history(
                appointment_id,
                next_revision,
                "cancelled",
                commitment.now,
                commitment.actor,
                json!({"reason": reason}),
            )
            .await?;
        transaction.cancel_unsent_reminders(appointment_id).await?;
        transaction
            .insert_outbox(
                "cancellation",
                appointment_id,
                next_revision,
                commitment.now,
                json!({
                    "appointmentId": appointment_id,
                    "revision": next_revision,
                    "reason": reason,
                }),
            )
            .await?;
        let cancelled = ClaimRow {
            state: ClaimState::Cancelled,
            revision: next_revision,
            reason: reason.map(str::to_owned),
            closed_at: Some(commitment.now),
            ..appointment
        };
        if let Some(hooks) = commitment.hooks {
            hooks
                .capture(&transaction, APPOINTMENT_CANCELLED_TRIGGER, &cancelled)
                .await?;
        }
        let attempt_id = Uuid::new_v4();
        transaction
            .insert_attempt(
                attempt_id,
                &commitment,
                &scope,
                AttemptState::Completed,
                200,
                claim_receipt(
                    "booking",
                    &cancelled,
                    resource_is_member,
                    commitment.policy_revision,
                ),
            )
            .await?;
        let committed = self
            .commit_capacity(transaction, Some(&commitment), Witness::Attempt(attempt_id))
            .await;
        self.finish_commit(client, committed).await?;
        Ok(CommitOutcome::Cancelled(cancelled))
    }

    /// Read a retained successful command receipt for the exact owning caller.
    /// Absence, request mismatch and expiry all remain unresolved. This read
    /// never opens a capacity transaction or creates an idempotency attempt.
    pub async fn appointment_receipt(
        &self,
        issuer: &str,
        subject: &str,
        scope: &str,
        key: &str,
        request_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Value>, StoreError> {
        let client = self.client().await?;
        let reference = attempt_key_reference(issuer, subject, scope, key);
        let row = client
            .query_opt(
                "SELECT a.receipt FROM scheduling_attempts a \
                 JOIN scheduling_claims c ON c.claim_id=(a.receipt->'claim'->>'claimId')::uuid \
                 WHERE a.key_reference=$1 AND a.request_hash=$2 \
                 AND a.state='completed' AND a.status_code IN (200,201) \
                 AND a.erased_at IS NULL AND a.expires_at>$3 \
                 AND c.owner_issuer=$4 AND c.owner_subject=$5",
                &[&reference, &request_hash, &now, &issuer, &subject],
            )
            .await?;
        Ok(row.and_then(|row| row.get(0)))
    }

    /// Expire holds whose TTL has passed. Each expiry is a state change with
    /// its own history event, so the ledger never depends on the sweeper
    /// having run for capacity to be free: the snapshot query already
    /// discounts expired holds.
    pub async fn expire_due_holds(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        let rows = transaction
            .query(
                "UPDATE scheduling_claims SET state='expired', revision=revision + 1, \
                 closed_at=now(), changed_at=now() \
                 WHERE claim_id IN (\
                     SELECT claim_id FROM scheduling_claims \
                     WHERE kind='hold' AND state='active' AND hold_expires_at <= $1 \
                     ORDER BY hold_expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)\
                     RETURNING claim_id, revision",
                &[&now, &limit],
            )
            .await?;
        for row in &rows {
            let claim_id: Uuid = row.get(0);
            transaction
                .execute(
                    "INSERT INTO scheduling_history(event_id, claim_id, revision, kind, \
                     occurred_at, actor, detail) \
                     VALUES($1,$2,$3,'expired',$4,'system','{}')",
                    &[&Uuid::new_v4(), &claim_id, &row.get::<_, i64>(1), &now],
                )
                .await?;
        }
        transaction.commit().await?;
        Ok(rows.len() as u64)
    }

    /// A pooled connection for the delivery-intent dispatcher.
    pub(crate) async fn intent_dispatch_client(
        &self,
    ) -> Result<deadpool_postgres::Client, StoreError> {
        self.client().await
    }

    /// The intents nothing will deliver without an operator, oldest first.
    ///
    /// A deployment that declares no reminders destination sets every intent
    /// aside locally, and a destination that refused an intent, or failed
    /// every attempt the policy allowed, leaves it failed. Both are recorded
    /// and then waited on by nobody, so without a read path an operator
    /// cannot tell either has happened. Delivered intents are not listed,
    /// and neither are pending or leased ones: the dispatcher is still
    /// carrying those. A reminder cancelled, or set aside, because its
    /// appointment was cancelled or moved is not listed either: nobody is
    /// meant to deliver it.
    pub async fn undelivered_intents(
        &self,
        limit: i64,
    ) -> Result<Vec<UndeliveredIntent>, StoreError> {
        let limit = validated_undelivered_intents_limit(limit)?;
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT outbox_id, purpose, claim_id, appointment_revision, due_at, \
                 CASE WHEN last_failure_class = 'destination_unconfigured' \
                      THEN 'local' ELSE 'failed' END, \
                 attempt::integer, payload FROM scheduling_outbox \
                 WHERE state IN ('dead-lettered','expired') \
                   AND last_failure_class IS DISTINCT FROM 'superseded' \
                 ORDER BY due_at, outbox_id LIMIT $1",
                &[&limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|row| UndeliveredIntent {
                outbox_id: row.get(0),
                purpose: row.get(1),
                claim_id: row.get(2),
                appointment_revision: row.get(3),
                due_at: row.get(4),
                delivery_state: row.get(5),
                attempts: row.get(6),
                payload: row.get(7),
            })
            .collect())
    }

    /// Erase cursors whose fifteen minutes have passed.
    pub async fn erase_expired_cursors(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let client = self.client().await?;
        Ok(client
            .execute(
                "DELETE FROM scheduling_cursors WHERE expires_at <= $1",
                &[&now],
            )
            .await?)
    }

    /// Record a refused attempt outside the capacity transaction: the store
    /// refused the admission and rolled back, so the service writes the
    /// receipt a replay of the same key must answer with. A concurrent writer
    /// of the same key already stored one; the conflict is not an error,
    /// because either receipt answers the same replay.
    pub async fn record_refused_attempt(
        &self,
        commitment: &Commitment<'_>,
        scope: &str,
        status_code: u16,
        receipt: Value,
    ) -> Result<Option<(u16, Value)>, CommitError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        let written = transaction
            .execute(
                "INSERT INTO scheduling_attempts(attempt_id, key_reference, actor_issuer, \
                 actor_subject, scope, idempotency_key, request_hash, state, status_code, receipt, \
                 expires_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,'refused',$8,$9,$10) ON CONFLICT DO NOTHING",
                &[
                    &Uuid::new_v4(),
                    &commitment.key_reference(scope),
                    &commitment.actor_issuer,
                    &commitment.actor_subject,
                    &scope,
                    &commitment.idempotency_key,
                    &commitment.request_hash,
                    &i32::from(status_code),
                    &receipt,
                    &commitment.attempt_expires_at,
                ],
            )
            .await?;
        if written == 1 {
            transaction.commit().await?;
            return Ok(None);
        }
        match replay_stored_attempt(&transaction, commitment, scope).await? {
            Some(ReplayOutcome::Replay {
                status_code,
                receipt,
            }) => {
                transaction.commit().await?;
                Ok(Some((status_code, receipt)))
            }
            Some(ReplayOutcome::Refused(error)) => Err(error),
            None => Err(StoreError::Corrupt.into()),
        }
    }

    /// Clear raw ownership once a claim's end or earlier closure is beyond
    /// the configured window. Expired holds use their actual expiry even if
    /// the expiry worker recorded closure later. Consuming a hold closes it;
    /// the appointment created from it retains its own independent owner.
    ///
    /// The digest binds the fixed domain, the claim UUID bytes, and the two
    /// UTF-8 owner values prefixed by their big-endian u64 byte lengths. It
    /// is scoped to one claim and never used for authorization. PostgreSQL
    /// computes it and clears the raw pair in one atomic row update, whose
    /// predicate is rechecked after a concurrent reschedule or closure.
    pub async fn erase_expired_claim_owners(
        &self,
        now: DateTime<Utc>,
        retention_days: u32,
    ) -> Result<u64, StoreError> {
        if !(1..=crate::config::MAX_CLAIM_OWNER_RETENTION_DAYS).contains(&retention_days) {
            return Err(StoreError::Configuration);
        }
        let cutoff = now
            .checked_sub_signed(TimeDelta::days(i64::from(retention_days)))
            .ok_or(StoreError::Configuration)?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        let erased = transaction.execute(
            "UPDATE scheduling_claims SET owner_reference='sha256:' || encode(sha256(\
             convert_to('scheduling-claim-owner-v1','UTF8') || uuid_send(claim_id) || \
             int8send(octet_length(convert_to(owner_issuer,'UTF8'))::bigint) || convert_to(owner_issuer,'UTF8') || \
             int8send(octet_length(convert_to(owner_subject,'UTF8'))::bigint) || convert_to(owner_subject,'UTF8')), 'hex'), \
             owner_issuer=NULL, owner_subject=NULL, owner_erased_at=$1, \
             party_references='[]'::jsonb, manager_source_issuer=NULL, manager_subject=NULL \
             WHERE owner_issuer IS NOT NULL AND \
             CASE WHEN kind='booking' THEN LEAST(displayed_end, closed_at) \
                  ELSE LEAST(hold_expires_at, closed_at) END <= $2",
            &[&now, &cutoff],
        ).await?;
        transaction.commit().await?;
        Ok(erased)
    }

    /// Prune at most 256 settled outbox intents of any purpose
    /// (confirmation, change, cancellation, reminder) and 256 terminal hook
    /// deliveries per tick, using the configured receipt metadata horizon.
    /// An intent is settled once delivered, cancelled before any attempt,
    /// or set aside as superseded: nobody is meant to act on any of them.
    /// Pending, leased and every other set-aside intent remain retained;
    /// hooks also preserve replay until payload expiry has completed.
    pub async fn erase_terminal_dispatch(
        &self,
        now: DateTime<Utc>,
        receipt_retention_days: u32,
    ) -> Result<u64, StoreError> {
        if !(1..=crate::config::MAX_RECEIPT_RETENTION_DAYS).contains(&receipt_retention_days) {
            return Err(StoreError::Configuration);
        }
        let cutoff = now
            .checked_sub_signed(TimeDelta::days(i64::from(receipt_retention_days)))
            .ok_or(StoreError::Configuration)?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        let schema = current_schema_in(&*transaction).await?;
        let reminders = transaction
            .execute(
                "DELETE FROM scheduling_outbox WHERE outbox_id IN (
                SELECT outbox_id FROM scheduling_outbox
                WHERE (state='delivered' AND delivered_at <= $1)
                   OR (state='cancelled' AND updated_at <= $1)
                   OR (state='dead-lettered' AND last_failure_class='superseded'
                       AND dead_lettered_at <= $1)
                ORDER BY COALESCE(delivered_at, dead_lettered_at, updated_at), outbox_id
                LIMIT 256 FOR UPDATE SKIP LOCKED
             )",
                &[&cutoff],
            )
            .await?;
        let hooks = registry_platform_hooks::delivery::prune_terminal_deliveries(
            &transaction,
            &schema,
            cutoff.into(),
        )
        .await
        .map_err(StoreError::DispatchRetention)?;
        transaction.commit().await?;
        Ok(reminders + hooks)
    }

    /// Erase idempotency receipts past their retention period. The answer and
    /// the raw issuer, subject, and key are dropped together; the row is kept
    /// under its key reference and stamped erased. A key that answered once
    /// stays spent for its caller, so a retry after the period is refused as
    /// expired rather than executed again as a fresh request, and the row is
    /// never deleted.
    ///
    /// Claim ownership has its own retention pass. Claim, history and outbox
    /// rows remain; audit entries live under the audit destination's retention.
    pub async fn erase_expired_attempts(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let client = self.client().await?;
        Ok(client
            .execute(
                "UPDATE scheduling_attempts SET erased_at=$1, receipt=NULL, \
                 actor_issuer=NULL, actor_subject=NULL, idempotency_key=NULL \
                 WHERE expires_at <= $1 AND erased_at IS NULL",
                &[&now],
            )
            .await?)
    }
}

const SELECT_CLAIM: &str = "SELECT claim_id, kind, state, offering, supply_id, channel, \
     displayed_start, displayed_end, occupied_start, occupied_end, units, duplicate_key, \
     external_references, hold_expires_at, revision, policy_revision, actor, reason, created_at, closed_at, \
     owner_issuer, owner_subject, recipient_count, attendee_count, party_references, \
     manager_source_issuer, manager_subject \
     FROM scheduling_claims WHERE claim_id=$1";

/// The consuming-claim filter, with hold expiry evaluated in the query. This
/// is the sentence the whole capacity contract turns on: an expired hold
/// stops consuming capacity at its expiry, whether or not any worker has
/// touched it.
const CONSUMING_CLAUSES: &str =
    "SELECT c.claim_id, a.offering, a.resource_id, c.kind, c.channel, a.occupied_start, \
     a.occupied_end, a.units, c.duplicate_key, c.hold_expires_at \
     FROM scheduling_claim_allocations AS a \
     JOIN scheduling_claims AS c ON c.claim_id=a.claim_id \
     WHERE c.state='active' \
       AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > $4)) \
       AND a.resource_id = ANY($1) \
       AND a.occupied_start < $3::timestamptz AND $2::timestamptz < a.occupied_end \
     ORDER BY a.occupied_start, a.claim_id, a.resource_id";

fn map_claim_row(row: Row) -> Result<ClaimRow, StoreError> {
    Ok(ClaimRow {
        claim_id: row.get(0),
        kind: match row.get::<_, String>(1).as_str() {
            "booking" => LedgerKind::Booking,
            "hold" => LedgerKind::Hold,
            "window" => LedgerKind::Window,
            _ => return Err(StoreError::Corrupt),
        },
        state: match row.get::<_, String>(2).as_str() {
            "active" => ClaimState::Active,
            "released" => ClaimState::Released,
            "cancelled" => ClaimState::Cancelled,
            "consumed" => ClaimState::Consumed,
            _ => ClaimState::Expired,
        },
        offering: row.get(3),
        supply_id: row.get(4),
        channel: row.get(5),
        displayed_start: row.get(6),
        displayed_end: row.get(7),
        occupied_start: row.get(8),
        occupied_end: row.get(9),
        units: row.get(10),
        allocations: Vec::new(),
        duplicate_key: row.get(11),
        external_references: serde_json::from_value(row.get(12))
            .map_err(|_| StoreError::Corrupt)?,
        hold_expires_at: row.get(13),
        revision: row.get(14),
        policy_revision: row.get(15),
        actor: row.get(16),
        reason: row.get(17),
        created_at: row.get(18),
        closed_at: row.get(19),
        owner: match (row.get(20), row.get(21)) {
            (Some(issuer), Some(subject)) => Some(ClaimOwner { issuer, subject }),
            _ => None,
        },
        party: match (row.get::<_, Option<i32>>(22), row.get::<_, Option<i32>>(23)) {
            (Some(recipients), Some(attendees)) => Some(PartyCounts {
                recipients: u32::try_from(recipients).map_err(|_| StoreError::Corrupt)?,
                attendees: u32::try_from(attendees).map_err(|_| StoreError::Corrupt)?,
            }),
            (None, None) => None,
            _ => return Err(StoreError::Corrupt),
        },
        party_references: serde_json::from_value(row.get(24)).map_err(|_| StoreError::Corrupt)?,
        source_manager: match (row.get(25), row.get(26)) {
            (Some(source_issuer), Some(subject)) => Some(SourceBoundManager {
                source_issuer,
                subject,
            }),
            (None, None) => None,
            _ => return Err(StoreError::Corrupt),
        },
    })
}

/// Attach each claim's allocation rows to it: the primary requirement first,
/// then each additional requirement in index order, every part in order.
async fn load_claim_allocations(
    client: &impl DeadpoolGenericClient,
    claims: &mut [ClaimRow],
) -> Result<(), StoreError> {
    if claims.is_empty() {
        return Ok(());
    }
    let claim_ids: Vec<Uuid> = claims.iter().map(|claim| claim.claim_id).collect();
    let rows = client
        .query(
            "SELECT claim_id, requirement_kind, requirement_index, offering, resource_id, \
             units, occupied_start, occupied_end \
             FROM scheduling_claim_allocations \
             WHERE claim_id = ANY($1) AND operational_mode='exact-time' \
             ORDER BY claim_id, CASE requirement_kind WHEN 'primary' THEN -1 ELSE requirement_index END, \
                      part_index",
            &[&claim_ids],
        )
        .await?;
    for row in rows {
        let claim_id: Uuid = row.get(0);
        let claim = claims
            .iter_mut()
            .find(|claim| claim.claim_id == claim_id)
            .ok_or(StoreError::Corrupt)?;
        let requirement = match row.get::<_, String>(1).as_str() {
            "primary" => AllocationRequirementDocument::Primary,
            "additional" => AllocationRequirementDocument::Additional {
                index: u8::try_from(row.get::<_, i16>(2)).map_err(|_| StoreError::Corrupt)?,
            },
            _ => return Err(StoreError::Corrupt),
        };
        claim.allocations.push(AllocationDocument {
            requirement,
            offering: row.get(3),
            resource: row.get(4),
            units: u32::try_from(row.get::<_, i32>(5)).map_err(|_| StoreError::Corrupt)?,
            occupied_start: row.get(6),
            occupied_end: row.get(7),
        });
    }
    Ok(())
}

fn group_pool_members(
    pool_ids: Vec<String>,
    members: Vec<(String, PoolMember)>,
) -> Vec<registry_booking_core::ResourcePool> {
    let mut by_pool: HashMap<String, Vec<PoolMember>> = HashMap::with_capacity(pool_ids.len());
    for (pool_id, member) in members {
        by_pool.entry(pool_id).or_default().push(member);
    }
    pool_ids
        .into_iter()
        .map(|id| {
            let members = by_pool.remove(&id).unwrap_or_default();
            registry_booking_core::ResourcePool { id, members }
        })
        .collect()
}

fn snapshots_by_supply(claims: Vec<LedgerClaim>) -> HashMap<String, LedgerSnapshot> {
    let mut grouped: HashMap<String, Vec<LedgerClaim>> = HashMap::new();
    for claim in claims {
        grouped
            .entry(claim.supply_id.clone())
            .or_default()
            .push(claim);
    }
    grouped
        .into_iter()
        .map(|(supply_id, claims)| (supply_id, LedgerSnapshot { claims }))
        .collect()
}

fn snapshot_from_rows(rows: Vec<Row>) -> LedgerSnapshot {
    LedgerSnapshot {
        claims: rows
            .iter()
            .map(|row| LedgerClaim {
                id: row.get::<_, Uuid>(0).to_string(),
                offering: row.get(1),
                supply_id: row.get(2),
                kind: match row.get::<_, String>(3).as_str() {
                    "booking" => LedgerKind::Booking,
                    "hold" => LedgerKind::Hold,
                    "window" => LedgerKind::Window,
                    _ => unreachable!("database claim-kind constraint rejected this value"),
                },
                channel: row.get(4),
                start: row.get(5),
                end: row.get(6),
                units: u32::try_from(row.get::<_, i32>(7)).unwrap_or(u32::MAX),
                duplicate_key: row.get(8),
                expires_at: row.get(9),
            })
            .collect(),
    }
}

impl<'a> CommitSupply<'a> {
    /// The offering whose operational labels, reminders, and duplicate rule
    /// the logical claim carries: a bundle's primary line.
    fn primary(&self) -> Result<&'a registry_booking_core::OfferingPolicy, StoreError> {
        match *self {
            Self::Single { offering, .. } => Ok(offering),
            Self::Bundle(lines) => Ok(lines.first().ok_or(StoreError::Corrupt)?.offering),
        }
    }

    /// Whether the claim names a pool member: every placement except a
    /// window's.
    fn resource_is_member(&self) -> bool {
        matches!(self, Self::Bundle(_))
    }

    fn snapshot_plan(
        &self,
        request: Option<&'a registry_booking_core::AdmissionRequest>,
        lock: ClaimLock,
    ) -> Result<SnapshotPlan<'a>, CommitError> {
        match *self {
            Self::Single { supply, .. } => Ok(SnapshotPlan::Single(supply)),
            Self::Bundle(lines) => {
                let request = request.ok_or(StoreError::Corrupt)?;
                match lock {
                    // The request restates the hold's own length. Whether the
                    // offering still sells it is decided once the hold is
                    // read, by the comparison that covers every other term.
                    ClaimLock::Hold(_) => Ok(SnapshotPlan::Bundle {
                        lines,
                        request,
                        duration_minutes: request.duration_minutes.ok_or(StoreError::Corrupt)?,
                    }),
                    ClaimLock::NoClaim
                    | ClaimLock::CallerHolds { .. }
                    | ClaimLock::Appointment(_) => SnapshotPlan::bundle(lines, request),
                }
            }
        }
    }

    /// Whether every offering in this commitment stands in `held` exactly as
    /// it is published now. The whole entry is compared, so a term added to
    /// an offering later counts without being listed here.
    fn offerings_unchanged_since(&self, held: &BookingPolicy) -> bool {
        let unchanged = |current: &registry_booking_core::OfferingPolicy| {
            held.offering(&current.id) == Some(current)
        };
        match *self {
            Self::Single { offering, .. } => unchanged(offering),
            Self::Bundle(lines) => lines.iter().all(|line| unchanged(line.offering)),
        }
    }

    /// The supply anchors an appointment occupies now and a move may leave,
    /// read before any lock is taken so the move can hold them with the
    /// anchors it enters.
    async fn current_anchors(
        &self,
        transaction: &deadpool_postgres::Transaction<'_>,
        appointment_id: Uuid,
    ) -> Result<Vec<String>, CommitError> {
        match *self {
            Self::Single { supply, .. } => Ok(transaction
                .query_opt(
                    "SELECT supply_id FROM scheduling_claims WHERE claim_id=$1 AND kind='booking'",
                    &[&appointment_id],
                )
                .await
                .map_err(StoreError::from)?
                .map(|row| row.get::<_, String>(0))
                .filter(|current| *current != supply.window.id)
                .into_iter()
                .collect()),
            Self::Bundle(_) => Ok(transaction
                .query(
                    "SELECT DISTINCT anchor_id FROM scheduling_claim_allocations \
                     WHERE claim_id=$1 AND anchor_id IS NOT NULL ORDER BY anchor_id",
                    &[&appointment_id],
                )
                .await?
                .into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect()),
        }
    }

    /// Whether any offering in this commitment enforces `duplicateActiveKey`.
    fn has_duplicate_active_key(&self) -> bool {
        match *self {
            Self::Single { offering, .. } => offering.duplicate_active_key.is_some(),
            Self::Bundle(lines) => lines
                .iter()
                .any(|line| line.offering.duplicate_active_key.is_some()),
        }
    }

    /// The duplicate-keyed offerings and key that a commitment checks across
    /// the ledger, in sorted deduplicated offering-id order. Returns `None`
    /// when no involved offering enforces `duplicateActiveKey`.
    fn duplicate_keyed_offerings<'r>(
        &self,
        duplicate_key: &'r str,
    ) -> Option<(Vec<String>, &'r str)> {
        let mut offerings = match *self {
            Self::Single { offering, .. } => {
                if offering.duplicate_active_key.is_some() {
                    vec![offering.id.clone()]
                } else {
                    Vec::new()
                }
            }
            Self::Bundle(lines) => lines
                .iter()
                .filter(|line| line.offering.duplicate_active_key.is_some())
                .map(|line| line.offering.id.clone())
                .collect(),
        };
        if offerings.is_empty() {
            return None;
        }
        offerings.sort();
        offerings.dedup();
        Some((offerings, duplicate_key))
    }

    /// Admit `request` against the locked snapshot and place its claim.
    fn evaluate(
        &self,
        request: &registry_booking_core::AdmissionRequest,
        snapshot: &LedgerSnapshot,
        commitment: &Commitment<'_>,
        exclude: Option<&str>,
    ) -> Result<Placement<'a>, CommitError> {
        match *self {
            Self::Single { offering, supply } => {
                let admission = evaluate(offering, supply, request, snapshot, commitment, exclude)?;
                Ok(Placement {
                    // A window admission names no resource: the claim
                    // occupies the window it was admitted to, which a
                    // reschedule may change.
                    supply_id: admission
                        .resource
                        .unwrap_or_else(|| supply.window.id.clone()),
                    units: i32::try_from(admission.units).map_err(|_| StoreError::Corrupt)?,
                    offering: admission.offering,
                    start: admission.start,
                    end: admission.end,
                    occupied_start: admission.occupied_start,
                    occupied_end: admission.occupied_end,
                    allocations: None,
                })
            }
            Self::Bundle(lines) => Placement::bundle(
                lines,
                evaluate_bundle(lines, request, snapshot, commitment, exclude, false)?,
            ),
        }
    }

    /// Place the booking a confirmed hold becomes, on the hold's own terms.
    fn confirm(
        &self,
        hold: &ClaimRow,
        request: Option<&registry_booking_core::AdmissionRequest>,
        snapshot: &LedgerSnapshot,
        commitment: &Commitment<'_>,
    ) -> Result<Placement<'a>, CommitError> {
        match *self {
            Self::Single { offering, supply } => {
                // The published schedule may close a held day, by policy or
                // by the records, without changing the offering.
                covering_opening(
                    supply.open,
                    supply.closures,
                    hold.occupied_start,
                    hold.occupied_end,
                )?;
                // The hold's own reservation transfers to the booking in this
                // same transaction, so window capacity does not change. The
                // held offering is checked above, and an offering that keys
                // duplicate actives still re-checks offering-wide active
                // bookings under the duplicate advisory lock so another window
                // cannot have been booked while this hold was live.
                if offering.duplicate_active_key.is_some() {
                    let own_claim_id = hold.claim_id.to_string();
                    match hold.duplicate_key.as_deref() {
                        None => return Err(AdmissionRefusal::DuplicateKeyRequired.into()),
                        Some(key)
                            if snapshot.duplicate_active(
                                &offering.id,
                                key,
                                Some(&own_claim_id),
                                commitment.now,
                            ) =>
                        {
                            return Err(AdmissionRefusal::DuplicateActiveBooking.into());
                        }
                        Some(_) => {}
                    }
                }
                Ok(Placement {
                    offering: hold.offering.clone(),
                    start: hold.displayed_start,
                    end: hold.displayed_end,
                    supply_id: hold.supply_id.clone(),
                    occupied_start: hold.occupied_start,
                    occupied_end: hold.occupied_end,
                    units: hold.units,
                    allocations: None,
                })
            }
            Self::Bundle(lines) => {
                let request = request.ok_or(StoreError::Corrupt)?;
                let placement = Placement::bundle(
                    lines,
                    confirm_stored_bundle(lines, request, snapshot, commitment, hold)?,
                )?;
                if placement.documents() != Some(hold.allocations.as_slice()) {
                    return Err(StoreError::Corrupt.into());
                }
                Ok(Placement {
                    offering: hold.offering.clone(),
                    start: hold.displayed_start,
                    end: hold.displayed_end,
                    ..placement
                })
            }
        }
    }

    /// Whether the supply an appointment occupies now is one this
    /// transaction holds. Only a window move can leave its anchor; every
    /// other placement's anchor is the one it decides against.
    fn holds_claim_anchor(&self, current_anchors: &[String], claim: &ClaimRow) -> bool {
        match *self {
            Self::Single { supply, .. } => {
                claim.supply_id == supply.window.id || current_anchors.contains(&claim.supply_id)
            }
            Self::Bundle(_) => true,
        }
    }
}

/// What a commitment's snapshot reads, resolved before any lock is taken so
/// that a request the policy refuses outright waits on nothing.
enum SnapshotPlan<'a> {
    Single(&'a SupplyContext<'a>),
    Bundle {
        lines: &'a [BundleSupplyLine<'a>],
        request: &'a registry_booking_core::AdmissionRequest,
        duration_minutes: u32,
    },
}

impl<'a> SnapshotPlan<'a> {
    fn bundle(
        lines: &'a [BundleSupplyLine<'a>],
        request: &'a registry_booking_core::AdmissionRequest,
    ) -> Result<Self, CommitError> {
        let Some(primary) = lines.first() else {
            return Err(StoreError::Corrupt.into());
        };
        let duration_minutes = primary
            .exact
            .selected_duration_minutes(request.duration_minutes)
            .ok_or(AdmissionRefusal::DurationOutOfPolicy)?;
        Ok(Self::Bundle {
            lines,
            request,
            duration_minutes,
        })
    }

    /// The supply anchors to lock, with `also_held`, in supply-id order and
    /// without repeats.
    fn anchors(&self, also_held: &[String]) -> Vec<String> {
        let mut anchors = match self {
            Self::Single(supply) => vec![supply.window.id.clone()],
            // The anchor is the pool, not the members: two offerings on one
            // pool sell the same members and must serialize against each
            // other, and `apply_policy` anchors pool ids only.
            Self::Bundle { lines, .. } => {
                lines.iter().map(|line| line.exact.pool.clone()).collect()
            }
        };
        anchors.extend(also_held.iter().cloned());
        anchors.sort();
        anchors.dedup();
        anchors
    }

    async fn read(
        &self,
        transaction: &deadpool_postgres::Transaction<'_>,
        now: DateTime<Utc>,
        busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<LedgerSnapshot, CommitError> {
        match *self {
            Self::Single(supply) => Ok(single_snapshot(transaction, supply, now).await?),
            Self::Bundle {
                lines,
                request,
                duration_minutes,
            } => {
                bundle_snapshot(
                    transaction,
                    lines,
                    request,
                    duration_minutes,
                    now,
                    busy_source_bindings,
                )
                .await
            }
        }
    }
}

/// The claim lock a commitment takes after its supply anchors.
#[derive(Clone, Copy)]
enum ClaimLock {
    /// A direct appointment creates its claim and locks none.
    NoClaim,
    /// A hold takes the caller's hold-ceiling lock and counts the caller's
    /// active holds under it.
    CallerHolds { max_per_caller: u32 },
    /// A confirmation locks the active hold it consumes.
    Hold(Uuid),
    /// A reschedule locks the active appointment it moves.
    Appointment(Uuid),
}

/// What a commitment holds once every lock is taken.
struct Locked {
    snapshot: LedgerSnapshot,
    /// The claim the commitment acts on, locked `FOR UPDATE`.
    claim: Option<ClaimRow>,
    /// The anchors a moved appointment occupied before this transaction.
    current_anchors: Vec<String>,
}

/// Take every lock one capacity commitment needs and read the ledger
/// snapshot it decides against. This is the one place the commitment lock
/// order is written:
///
/// 1. Every supply anchor, all at once and in supply-id order: the anchors
///    the commitment decides against and, for a reschedule, the anchors the
///    appointment occupies now. A move between two windows of one offering
///    releases units in the window it leaves and takes them in the one it
///    enters, so both are held before the snapshot and before any claim row,
///    and two moves in opposite directions serialize instead of
///    deadlocking.
/// 2. Any offering-wide duplicate-active advisory lock(s), in strictly
///    ascending advisory-key order, before the snapshot and duplicate lookup
///    run. Two concurrent direct appointments into different windows of one
///    arrival-window offering lock distinct supply anchors; taking the
///    duplicate lock here serializes their offering-wide check without
///    forming a cycle with supply anchors or later locks.
/// 3. The claim row the commitment acts on, `FOR UPDATE`, or for a new hold
///    the caller's hold-ceiling advisory lock. Both are taken after the
///    supply and duplicate locks, never before, so no pair of transactions
///    can hold what the other is waiting for.
/// 4. The revision guard's share lock on the meta row, matching records
///    publication's supply-then-meta order.
///
/// No commitment takes a supply anchor after a duplicate or claim lock.
/// Confirming a hold that carries no allocation rows
/// (`confirm_unallocated_hold`) places nothing, so it takes no anchor or
/// duplicate lock: only steps 3 and 4, in that order.
async fn lock_commitment(
    transaction: &deadpool_postgres::Transaction<'_>,
    supply: &CommitSupply<'_>,
    request: Option<&registry_booking_core::AdmissionRequest>,
    duplicate_key: Option<&str>,
    lock: ClaimLock,
    commitment: &Commitment<'_>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<Locked, CommitError> {
    let current_anchors = match lock {
        ClaimLock::Appointment(appointment_id) => {
            supply.current_anchors(transaction, appointment_id).await?
        }
        ClaimLock::NoClaim | ClaimLock::CallerHolds { .. } | ClaimLock::Hold(_) => Vec::new(),
    };
    let plan = supply.snapshot_plan(request, lock)?;
    transaction
        .lock_supply(&plan.anchors(&current_anchors))
        .await?;
    let duplicate_check = duplicate_key.and_then(|key| supply.duplicate_keyed_offerings(key));
    if let Some((offerings, duplicate_key)) = &duplicate_check {
        transaction
            .lock_duplicate_keys(offerings, duplicate_key)
            .await?;
    }
    let mut snapshot = plan
        .read(transaction, commitment.now, busy_source_bindings)
        .await?;
    if let Some((offerings, duplicate_key)) = duplicate_check {
        include_active_duplicates_for_offerings(
            transaction,
            &mut snapshot,
            &offerings,
            duplicate_key,
            commitment.now,
        )
        .await?;
    }
    let claim = match lock {
        ClaimLock::NoClaim => None,
        ClaimLock::CallerHolds { max_per_caller } => {
            if transaction
                .lock_caller_and_count_active_holds(
                    commitment.actor_issuer,
                    commitment.actor_subject,
                    commitment.now,
                )
                .await?
                >= i64::from(max_per_caller)
            {
                return Err(CommitError::HoldCeiling);
            }
            None
        }
        ClaimLock::Hold(hold_id) => Some(managed_hold(transaction, hold_id, commitment).await?),
        ClaimLock::Appointment(appointment_id) => {
            Some(active_claim(transaction, appointment_id, LedgerKind::Booking).await?)
        }
    };
    let superseded = match lock {
        ClaimLock::Hold(_) => CommitError::PolicyStale,
        ClaimLock::NoClaim | ClaimLock::CallerHolds { .. } | ClaimLock::Appointment(_) => {
            AdmissionRefusal::PolicyChanged.into()
        }
    };
    guard_revisions(transaction, commitment, superseded).await?;
    Ok(Locked {
        snapshot,
        claim,
        current_anchors,
    })
}

/// The active hold a commitment acts on, locked, once the caller is known to
/// manage it. The caller is checked against the stored hold before its state
/// is read, so a caller that does not manage a hold learns nothing of its
/// state, whatever that state is. A hold that is closed or of another kind is
/// answered as released to the caller that manages it. A row that is gone has
/// no manager to check, so it is answered as released to every caller.
async fn managed_hold(
    transaction: &deadpool_postgres::Transaction<'_>,
    hold_id: Uuid,
    commitment: &Commitment<'_>,
) -> Result<ClaimRow, CommitError> {
    let hold = transaction
        .claim_in_transaction(hold_id)
        .await?
        .ok_or(AdmissionRefusal::HoldReleased)?;
    if !hold.is_managed_by(commitment) {
        return Err(CommitError::Unauthorized);
    }
    if hold.kind != LedgerKind::Hold || hold.state != ClaimState::Active {
        return Err(AdmissionRefusal::HoldReleased.into());
    }
    Ok(hold)
}

/// Refuse to confirm `hold` when an offering it uses changed since the
/// revision the hold was made under. The caller holds the revision guard's
/// share lock, so the supply's offerings are the current published ones until
/// this transaction ends.
///
/// A held revision this release cannot read proves nothing about the
/// offering, so it refuses as a change does; a damaged one fails.
async fn check_held_offerings(
    transaction: &deadpool_postgres::Transaction<'_>,
    supply: &CommitSupply<'_>,
    hold: &ClaimRow,
    commitment: &Commitment<'_>,
) -> Result<(), CommitError> {
    if hold.policy_revision == commitment.policy_revision {
        return Ok(());
    }
    let held = match retained_revision(transaction, hold.policy_revision).await {
        Ok(Some(policy)) => policy,
        Ok(None) => {
            tracing::warn!(
                policy_revision = hold.policy_revision,
                "a hold is refused because the policy document it was made under is unavailable"
            );
            return Err(AdmissionRefusal::PolicyChanged.into());
        }
        Err(error @ StoreError::StoredByEarlierRelease { .. }) => {
            tracing::warn!(
                %error,
                policy_revision = hold.policy_revision,
                "a hold is refused because the policy document it was made under cannot be compared"
            );
            return Err(AdmissionRefusal::PolicyChanged.into());
        }
        Err(error) => return Err(error.into()),
    };
    if supply.offerings_unchanged_since(&held) {
        Ok(())
    } else {
        Err(AdmissionRefusal::PolicyChanged.into())
    }
}

/// The active claim of `kind` a commitment acts on, locked. A claim that is
/// gone, closed, or of another kind is answered as released.
async fn active_claim(
    transaction: &deadpool_postgres::Transaction<'_>,
    claim_id: Uuid,
    kind: LedgerKind,
) -> Result<ClaimRow, CommitError> {
    let claim = transaction
        .claim_in_transaction(claim_id)
        .await?
        .ok_or(AdmissionRefusal::HoldReleased)?;
    if claim.kind != kind || claim.state != ClaimState::Active {
        return Err(AdmissionRefusal::HoldReleased.into());
    }
    Ok(claim)
}

/// Open a commitment's capacity transaction: mark it as an allocation
/// writer, answer a stored attempt under the same key, and refuse a grant
/// that already lapsed before any lock is taken. `Some` is the stored answer,
/// which the caller commits and returns.
async fn open_commitment(
    transaction: &deadpool_postgres::Transaction<'_>,
    commitment: &Commitment<'_>,
    scope: &str,
) -> Result<Option<CommitOutcome>, CommitError> {
    mark_allocation_writer(transaction).await?;
    match replay_stored_attempt(transaction, commitment, scope).await? {
        Some(ReplayOutcome::Replay {
            status_code,
            receipt,
        }) => {
            return Ok(Some(CommitOutcome::Replay {
                status_code,
                receipt,
            }))
        }
        Some(ReplayOutcome::Refused(error)) => return Err(error),
        None => {}
    }
    check_grant_current(commitment)?;
    Ok(None)
}

/// Announce a booking a commitment wrote: its confirmation intent, its
/// reminders, and its confirmed hook event, in the booking's transaction.
async fn announce_booking(
    transaction: &deadpool_postgres::Transaction<'_>,
    claim: &ClaimRow,
    offering: &registry_booking_core::OfferingPolicy,
    commitment: &Commitment<'_>,
) -> Result<(), CommitError> {
    transaction
        .insert_outbox(
            "confirmation",
            claim.claim_id,
            1,
            commitment.now,
            confirmation_payload(claim, commitment.policy_revision),
        )
        .await?;
    mint_reminders(transaction, claim, offering, commitment.now).await?;
    if let Some(hooks) = commitment.hooks {
        hooks
            .capture(transaction, APPOINTMENT_CONFIRMED_TRIGGER, claim)
            .await?;
    }
    Ok(())
}

/// Where one commitment places its claim, decided under the commitment's
/// locks: the claim row's terms and, for a bundle, every physical allocation
/// beside it.
struct Placement<'a> {
    offering: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    supply_id: String,
    occupied_start: DateTime<Utc>,
    occupied_end: DateTime<Utc>,
    units: i32,
    allocations: Option<PlacedAllocations<'a>>,
}

/// The physical allocations of a bundle placement.
struct PlacedAllocations<'a> {
    lines: &'a [BundleSupplyLine<'a>],
    admission: BundleAdmission,
    documents: Vec<AllocationDocument>,
}

impl<'a> Placement<'a> {
    /// A bundle's claim row carries its primary allocation.
    fn bundle(
        lines: &'a [BundleSupplyLine<'a>],
        admission: BundleAdmission,
    ) -> Result<Self, CommitError> {
        let primary = admission
            .allocations
            .iter()
            .find(|allocation| allocation.requirement_id == "primary")
            .ok_or(StoreError::Corrupt)?;
        let supply_id = primary.resource.clone();
        let occupied_start = primary.occupied_start;
        let occupied_end = primary.occupied_end;
        let units = i32::try_from(primary.units).map_err(|_| StoreError::Corrupt)?;
        let documents = allocation_documents(&admission)?;
        Ok(Self {
            offering: admission.offering.clone(),
            start: admission.start,
            end: admission.end,
            supply_id,
            occupied_start,
            occupied_end,
            units,
            allocations: Some(PlacedAllocations {
                lines,
                admission,
                documents,
            }),
        })
    }

    /// The allocations a bundle placement records; none for a single
    /// supply.
    fn documents(&self) -> Option<&[AllocationDocument]> {
        self.allocations
            .as_ref()
            .map(|allocations| allocations.documents.as_slice())
    }

    /// The claim a create writes from this placement and its request.
    fn new_claim<'c>(
        &'c self,
        kind: LedgerKind,
        operational: &'c registry_booking_core::OfferingPolicy,
        request: &'c registry_booking_core::AdmissionRequest,
        hold_expires_at: Option<DateTime<Utc>>,
        commitment: &'c Commitment<'_>,
    ) -> NewClaim<'c> {
        NewClaim {
            claim_id: Uuid::new_v4(),
            kind,
            state: ClaimState::Active,
            offering: &self.offering,
            operational_service: &operational.service,
            operational_location: &operational.location,
            operational_mode: operational.mode,
            supply_id: &self.supply_id,
            channel: request.channel.as_deref(),
            displayed_start: self.start,
            displayed_end: self.end,
            occupied_start: self.occupied_start,
            occupied_end: self.occupied_end,
            units: self.units,
            party: request.party,
            party_references: &request.party_references,
            source_manager: commitment.source_manager.as_ref(),
            duplicate_key: request.duplicate_key.as_deref(),
            external_references: &request.external_references,
            hold_expires_at,
            revision: 1,
            policy_revision: commitment.policy_revision,
            actor: commitment.actor,
            owner_issuer: commitment.actor_issuer,
            owner_subject: commitment.actor_subject,
            reason: None,
        }
    }

    /// Write a bundle's allocation rows beside the claim just inserted.
    async fn insert_allocations(
        &self,
        transaction: &deadpool_postgres::Transaction<'_>,
        claim: &mut ClaimRow,
    ) -> Result<(), CommitError> {
        if let Some(allocations) = &self.allocations {
            let stored = stored_bundle_allocations(&allocations.admission, allocations.lines)?;
            transaction
                .insert_claim_allocations(claim.claim_id, &stored)
                .await?;
            claim.allocations = allocations.documents.clone();
        }
        Ok(())
    }

    /// Replace a moved bundle's allocation rows with this placement's.
    async fn replace_allocations(
        &self,
        transaction: &deadpool_postgres::Transaction<'_>,
        claim_id: Uuid,
    ) -> Result<(), CommitError> {
        if let Some(allocations) = &self.allocations {
            let stored = stored_bundle_allocations(&allocations.admission, allocations.lines)?;
            transaction
                .replace_claim_allocations(claim_id, &stored)
                .await?;
        }
        Ok(())
    }
}

/// A history entry's detail, with a bundle commitment's allocations recorded
/// beside it.
fn with_allocations(mut detail: Value, allocations: Option<&[AllocationDocument]>) -> Value {
    if let Some(allocations) = allocations {
        detail["allocations"] = json!(allocations);
    }
    detail
}

/// Step 2: read the ledger snapshot of one single-supply admission, with
/// expiry evaluated in the query, under the anchor `lock_commitment` holds.
async fn single_snapshot(
    transaction: &deadpool_postgres::Transaction<'_>,
    supply: &SupplyContext<'_>,
    now: DateTime<Utc>,
) -> Result<LedgerSnapshot, StoreError> {
    let rows = transaction
        .query(
            "SELECT claim_id, offering, supply_id, kind, channel, occupied_start, occupied_end, \
             units, duplicate_key, hold_expires_at \
             FROM scheduling_claims \
             WHERE state='active' \
               AND (kind='booking' OR (kind='hold' AND hold_expires_at > $2)) \
               AND supply_id = $1 \
             ORDER BY occupied_start",
            &[&supply.window.id, &now],
        )
        .await?;
    Ok(snapshot_from_rows(rows))
}

/// Lock a bundle's supply anchors and read its snapshot, for a records swap
/// that re-places a standing claim's physical allocations.
async fn lock_bundle_and_snapshot(
    transaction: &deadpool_postgres::Transaction<'_>,
    lines: &[BundleSupplyLine<'_>],
    request: &registry_booking_core::AdmissionRequest,
    now: DateTime<Utc>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<LedgerSnapshot, CommitError> {
    let plan = SnapshotPlan::bundle(lines, request)?;
    transaction.lock_supply(&plan.anchors(&[])).await?;
    plan.read(transaction, now, busy_source_bindings).await
}

/// Read a bundle's ledger snapshot under the anchors its caller holds.
async fn bundle_snapshot(
    transaction: &deadpool_postgres::Transaction<'_>,
    lines: &[BundleSupplyLine<'_>],
    request: &registry_booking_core::AdmissionRequest,
    duration_minutes: u32,
    now: DateTime<Utc>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<LedgerSnapshot, CommitError> {
    let mut resources: Vec<String> = lines
        .iter()
        .flat_map(|line| line.members.iter().map(|member| member.resource_id.clone()))
        .collect();
    resources.sort();
    resources.dedup();
    let maximum_before = lines
        .iter()
        .map(|line| line.exact.buffer_before_minutes)
        .max()
        .unwrap_or(0);
    let maximum_after = lines
        .iter()
        .map(|line| line.exact.buffer_after_minutes)
        .max()
        .unwrap_or(0);
    let from = request
        .start
        .checked_sub_signed(TimeDelta::minutes(i64::from(maximum_before)))
        .ok_or(AdmissionRefusal::ScheduleUnpublished)?;
    let to = request
        .start
        .checked_add_signed(TimeDelta::minutes(
            i64::from(duration_minutes) + i64::from(maximum_after),
        ))
        .ok_or(AdmissionRefusal::ScheduleUnpublished)?;
    let limit =
        i64::try_from(MAXIMUM_CAPACITY_SNAPSHOT_ROWS + 1).map_err(|_| StoreError::Corrupt)?;
    let rows = transaction
        .query(
            "SELECT c.claim_id, a.offering, a.resource_id, c.kind, c.channel, \
             a.occupied_start, a.occupied_end, a.units, c.duplicate_key, c.hold_expires_at \
             FROM scheduling_claim_allocations AS a \
             JOIN scheduling_claims AS c ON c.claim_id=a.claim_id \
             WHERE c.state='active' \
               AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > $4)) \
               AND a.resource_id = ANY($1) \
               AND a.occupied_start < $3 AND $2 < a.occupied_end \
             ORDER BY a.occupied_start, a.claim_id, a.resource_id LIMIT $5",
            &[&resources, &from, &to, &now, &limit],
        )
        .await?;
    if rows.len() > MAXIMUM_CAPACITY_SNAPSHOT_ROWS {
        return Err(StoreError::CapacitySnapshotTooLarge.into());
    }
    let mut snapshot = snapshot_from_rows(rows);
    source_busy::append_busy_allocation_blocks(
        transaction,
        busy_source_bindings,
        lines,
        request.start,
        duration_minutes,
        now,
        &mut snapshot,
    )
    .await
    .map_err(source_busy::as_store_error)?;
    Ok(snapshot)
}

fn evaluate_bundle(
    lines: &[BundleSupplyLine<'_>],
    request: &registry_booking_core::AdmissionRequest,
    snapshot: &LedgerSnapshot,
    commitment: &Commitment<'_>,
    exclude: Option<&str>,
    confirming_hold: bool,
) -> Result<BundleAdmission, CommitError> {
    let contexts: Vec<_> = lines
        .iter()
        .map(|line| ExactTimeBundleLineContext {
            requirement_id: line.requirement_id.clone(),
            offering: line.offering,
            exact: line.exact,
            members: line.members,
            open: line.open,
            closures: line.closures,
            resource: line.resource,
            stored_resource: line.stored_resource,
            units: line.units,
        })
        .collect();
    match evaluate_exact_time_bundle(
        &ExactTimeBundleContext {
            lines: &contexts,
            snapshot,
            policy_revision: u64::try_from(commitment.policy_revision).unwrap_or(u64::MAX),
            now: commitment.now,
            exclude_reservation: exclude,
            confirming_hold,
            limits: AllocationLimits {
                maximum_requirements: registry_booking_core::MAXIMUM_ALLOCATION_REQUIREMENTS,
                maximum_units_per_requirement: registry_booking_core::MAXIMUM_RESOURCE_UNITS,
                maximum_candidate_resources: 4_096,
                maximum_standing_allocations: MAXIMUM_CAPACITY_SNAPSHOT_ROWS,
            },
        },
        request,
    ) {
        Ok(admission) => Ok(admission),
        Err(BundleEvaluationError::Admission(refusal)) => Err(refusal.into()),
        Err(BundleEvaluationError::Allocation(AllocationError::CapacityExhausted { .. })) => {
            Err(AdmissionRefusal::CapacityExhausted.into())
        }
        Err(BundleEvaluationError::Allocation(AllocationError::SnapshotTooLarge { .. })) => {
            Err(StoreError::CapacitySnapshotTooLarge.into())
        }
        Err(BundleEvaluationError::Shape) => Err(StoreError::Corrupt.into()),
        Err(error) => {
            tracing::info!(error = %error, "an atomic allocation request was invalid");
            Err(AdmissionRefusal::AtomicBundleRequired.into())
        }
    }
}

fn confirm_stored_bundle(
    lines: &[BundleSupplyLine<'_>],
    request: &registry_booking_core::AdmissionRequest,
    snapshot: &LedgerSnapshot,
    commitment: &Commitment<'_>,
    hold: &ClaimRow,
) -> Result<BundleAdmission, CommitError> {
    let evaluated = evaluate_bundle(
        lines,
        request,
        snapshot,
        commitment,
        Some(&hold.claim_id.to_string()),
        true,
    )?;
    if evaluated.start != hold.displayed_start || evaluated.end != hold.displayed_end {
        return Err(StoreError::Corrupt.into());
    }

    let standing_allocations = snapshot
        .consuming(commitment.now)
        .map(|claim| StandingAllocation {
            reservation_id: claim.id.clone(),
            resource_id: claim.supply_id.clone(),
            interval: AllocationInterval {
                start: claim.start,
                end: claim.end,
            },
            units: claim.units,
        })
        .collect::<Vec<_>>();
    let mut totals = HashMap::<String, u32>::new();
    let mut resources = HashMap::<(String, String), ()>::new();
    let mut allocations = Vec::with_capacity(hold.allocations.len());
    for allocation in &hold.allocations {
        let requirement_id = match allocation.requirement {
            AllocationRequirementDocument::Primary => "primary".to_owned(),
            AllocationRequirementDocument::Additional { index } => {
                format!("additional:{index}")
            }
        };
        let line = lines
            .iter()
            .find(|line| line.requirement_id == requirement_id)
            .ok_or(StoreError::Corrupt)?;
        let expected = evaluated
            .allocations
            .iter()
            .find(|part| part.requirement_id == requirement_id)
            .ok_or(StoreError::Corrupt)?;
        if allocation.offering != line.offering.id
            || allocation.offering != expected.offering
            || allocation.occupied_start != expected.occupied_start
            || allocation.occupied_end != expected.occupied_end
            || resources
                .insert((requirement_id.clone(), allocation.resource.clone()), ())
                .is_some()
        {
            return Err(StoreError::Corrupt.into());
        }
        let member = line
            .members
            .iter()
            .find(|member| member.resource_id == allocation.resource)
            .ok_or(AdmissionRefusal::CapacityExhausted)?;
        if !member.serves(&line.offering.requires_capabilities)
            || member.capacity_units == 0
            || !member.available_during(allocation.occupied_start, allocation.occupied_end)
        {
            return Err(AdmissionRefusal::CapacityExhausted.into());
        }
        let interval = AllocationInterval {
            start: allocation.occupied_start,
            end: allocation.occupied_end,
        };
        let other_units = maximum_concurrent_units(
            &allocation.resource,
            &interval,
            &standing_allocations,
            Some(&hold.claim_id.to_string()),
        )
        .map_err(|_| StoreError::Corrupt)?;
        if other_units
            .checked_add(allocation.units)
            .is_none_or(|units| units > member.capacity_units)
        {
            return Err(AdmissionRefusal::CapacityExhausted.into());
        }
        let total = totals.entry(requirement_id.clone()).or_default();
        *total = total
            .checked_add(allocation.units)
            .ok_or(StoreError::Corrupt)?;
        allocations.push(BundleAllocation {
            requirement_id,
            offering: allocation.offering.clone(),
            resource: allocation.resource.clone(),
            units: allocation.units,
            occupied_start: allocation.occupied_start,
            occupied_end: allocation.occupied_end,
        });
    }
    if lines
        .iter()
        .any(|line| totals.get(&line.requirement_id).copied() != Some(line.units))
        || totals.len() != lines.len()
    {
        return Err(StoreError::Corrupt.into());
    }
    Ok(BundleAdmission {
        offering: evaluated.offering,
        start: evaluated.start,
        end: evaluated.end,
        allocations,
    })
}

fn stored_bundle_allocations<'a>(
    admission: &'a BundleAdmission,
    lines: &'a [BundleSupplyLine<'a>],
) -> Result<Vec<NewClaimAllocation<'a>>, StoreError> {
    admission
        .allocations
        .iter()
        .map(|allocation| {
            let line = lines
                .iter()
                .find(|line| line.requirement_id == allocation.requirement_id)
                .ok_or(StoreError::Corrupt)?;
            Ok(NewClaimAllocation {
                requirement: &allocation.requirement_id,
                offering: &allocation.offering,
                operational_service: &line.offering.service,
                operational_location: &line.offering.location,
                anchor_id: &line.exact.pool,
                resource_id: &allocation.resource,
                occupied_start: allocation.occupied_start,
                occupied_end: allocation.occupied_end,
                units: allocation.units,
            })
        })
        .collect()
}

fn allocation_documents(
    admission: &BundleAdmission,
) -> Result<Vec<AllocationDocument>, StoreError> {
    admission
        .allocations
        .iter()
        .map(|allocation| {
            let requirement = if allocation.requirement_id == "primary" {
                AllocationRequirementDocument::Primary
            } else {
                let index = allocation
                    .requirement_id
                    .strip_prefix("additional:")
                    .and_then(|index| index.parse::<u8>().ok())
                    .ok_or(StoreError::Corrupt)?;
                AllocationRequirementDocument::Additional { index }
            };
            Ok(AllocationDocument {
                requirement,
                offering: allocation.offering.clone(),
                resource: allocation.resource.clone(),
                units: allocation.units,
                occupied_start: allocation.occupied_start,
                occupied_end: allocation.occupied_end,
            })
        })
        .collect()
}

/// Add the offering-wide duplicate facts that a time-bounded capacity snapshot
/// may omit for every keyed offering in one commitment. `lock_commitment` takes
/// the scoped duplicate-key advisory lock before this read, so concurrent
/// commitments targeting disjoint supply anchors (such as two windows of one
/// arrival-window offering) serialize on `(offering, duplicate_key)`.
///
/// The bounded lookup covers both the logical claim's primary offering and its
/// indexed allocation rows, so a secondary bundle line remains a duplicate fact
/// when it is later requested as either a primary or secondary line.
/// Duplicate-only snapshot rows use an internal resource name outside the
/// published candidate set: they inform the pure duplicate check without
/// counting physical capacity a second time.
///
/// A booking counts while its own time has not passed. The guard is there so
/// one party holds one live booking per offering, and a booking that has
/// already happened is not one: there is no completion transition, and
/// cancellation closes at the cutoff, so an elapsed booking counted here would
/// refuse that party the offering permanently.
async fn include_active_duplicates_for_offerings(
    transaction: &deadpool_postgres::Transaction<'_>,
    snapshot: &mut LedgerSnapshot,
    offerings: &[String],
    duplicate_key: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let limit =
        i64::try_from(MAXIMUM_CAPACITY_SNAPSHOT_ROWS + 1).map_err(|_| StoreError::Corrupt)?;
    let rows = transaction
        .query(
            "SELECT DISTINCT ON (claim_id,offering) \
               claim_id,offering,occupied_start,occupied_end,duplicate_key,hold_expires_at \
             FROM ( \
               SELECT c.claim_id,c.offering,c.occupied_start,c.occupied_end, \
                      c.duplicate_key,c.hold_expires_at \
               FROM scheduling_claims AS c \
               WHERE c.state='active' AND c.kind='booking' \
                 AND c.offering=ANY($1) AND c.duplicate_key=$2 AND c.occupied_end > $3 \
               UNION ALL \
               SELECT c.claim_id,a.offering,a.occupied_start,a.occupied_end, \
                      c.duplicate_key,c.hold_expires_at \
               FROM scheduling_claims AS c \
               JOIN scheduling_claim_allocations AS a ON a.claim_id=c.claim_id \
               WHERE c.state='active' AND c.kind='booking' \
                 AND a.offering=ANY($1) AND c.duplicate_key=$2 AND a.occupied_end > $3 \
             ) AS matched \
             ORDER BY claim_id,offering,occupied_end DESC LIMIT $4",
            &[&offerings, &duplicate_key, &now, &limit],
        )
        .await?;
    for row in rows {
        let id = row.get::<_, Uuid>(0).to_string();
        let offering: String = row.get(1);
        if snapshot
            .claims
            .iter()
            .any(|existing| existing.id == id && existing.offering == offering)
        {
            continue;
        }
        if snapshot.claims.len() >= MAXIMUM_CAPACITY_SNAPSHOT_ROWS {
            return Err(StoreError::CapacitySnapshotTooLarge);
        }
        snapshot.claims.push(LedgerClaim {
            id,
            supply_id: format!("duplicate-only:{offering}"),
            offering,
            kind: LedgerKind::Booking,
            channel: None,
            start: row.get(2),
            end: row.get(3),
            units: 1,
            duplicate_key: row.get(4),
            expires_at: row.get(5),
        });
    }
    Ok(())
}

/// The task-grant re-check at the door of the transaction: a request whose
/// grant already lapsed fails before any lock is taken.
fn check_grant_current(commitment: &Commitment<'_>) -> Result<(), CommitError> {
    check_grant_current_at(commitment, commitment.now)
}

/// The same expiry rule against an explicitly supplied observation of now,
/// which is how the store re-checks it at decision time.
fn check_grant_current_at(
    commitment: &Commitment<'_>,
    now: DateTime<Utc>,
) -> Result<(), CommitError> {
    match commitment.grant_exp_unix {
        Some(exp) if now.timestamp() < i64::try_from(exp).unwrap_or(i64::MAX) => Ok(()),
        Some(_) => Err(CommitError::GrantLapsed),
        // A mutating commitment without a grant never reaches the store: the
        // service refuses it before the transaction opens.
        None => Ok(()),
    }
}

/// The in-memory evaluator call, step 4.
///
/// `exclude` is the one standing claim this commitment replaces, supplied
/// only by the reschedule transaction from the appointment row it locks. A
/// create path passes `None`: the wire request cannot carry an exclusion, so
/// no caller can name another party's allocation out of the check.
fn evaluate(
    offering: &registry_booking_core::OfferingPolicy,
    supply: &SupplyContext<'_>,
    request: &registry_booking_core::AdmissionRequest,
    snapshot: &LedgerSnapshot,
    commitment: &Commitment<'_>,
    exclude: Option<&str>,
) -> Result<registry_booking_core::Admission, AdmissionRefusal> {
    evaluate_window_admission(
        &registry_booking_core::WindowContext {
            offering,
            window: supply.window,
            open: supply.open,
            closures: supply.closures,
            lead_time_minutes: supply.lead_time_minutes,
            horizon_days: supply.horizon_days,
            snapshot,
            policy_revision: u64::try_from(commitment.policy_revision).unwrap_or(u64::MAX),
            channels: supply.channels,
            now: commitment.now,
        },
        request,
        exclude,
    )
}

fn hold_ledger_claim(hold: &ClaimRow) -> LedgerClaim {
    LedgerClaim {
        id: hold.claim_id.to_string(),
        offering: hold.offering.clone(),
        supply_id: hold.supply_id.clone(),
        kind: hold.kind,
        channel: hold.channel.clone(),
        start: hold.occupied_start,
        end: hold.occupied_end,
        units: u32::try_from(hold.units).unwrap_or(u32::MAX),
        duplicate_key: hold.duplicate_key.clone(),
        expires_at: hold.hold_expires_at,
    }
}

/// The revision guard and its transaction-wide share lock.
///
/// A commitment may only land under the policy revision this process
/// actually evaluated and the records revision the request actually
/// resolved. The stored revisions are the deployment's current truth: a
/// policy published by another process, or a records swap another operator
/// wrote, makes the caller's whole evaluation stale, and the commitment is
/// refused rather than stamped with a revision whose rules it never saw.
/// `superseded` is the answer to a moved policy: a refusal for a request that
/// names a policy revision, and [`CommitError::PolicyStale`] for a hold
/// confirmation, which names none and may still stand under the current one.
/// The share lock holds both revisions still for the life of the transaction,
/// so they cannot move again between the guard and the commit. Exact and
/// arrival commitments take it after their supply anchor, matching records
/// publication's supply-then-meta order.
async fn guard_revisions(
    transaction: &deadpool_postgres::Transaction<'_>,
    commitment: &Commitment<'_>,
    superseded: CommitError,
) -> Result<(), CommitError> {
    let row = transaction
        .query_one(
            "SELECT policy_revision, facts_revision FROM scheduling_meta WHERE singleton FOR SHARE",
            &[],
        )
        .await?;
    let current_policy: i64 = row.get(0);
    let current_facts: i64 = row.get(1);
    if current_policy != commitment.policy_revision {
        return Err(superseded);
    }
    if current_facts != commitment.facts_revision {
        return Err(CommitError::FactsStale);
    }
    Ok(())
}

/// The current schema of a connection, refused unless it is a plain
/// lower-case identifier that statements may name without quoting.
async fn current_schema_in(
    client: &impl tokio_postgres::GenericClient,
) -> Result<String, StoreError> {
    let schema: Option<String> = client
        .query_one("SELECT current_schema()", &[])
        .await?
        .get(0);
    let schema = schema.ok_or(StoreError::Corrupt)?;
    let valid = !schema.is_empty()
        && schema.len() <= 63
        && schema
            .bytes()
            .next()
            .is_some_and(|byte| byte == b'_' || byte.is_ascii_lowercase())
        && schema
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if valid {
        Ok(schema)
    } else {
        Err(StoreError::Corrupt)
    }
}

/// Take the policy publication locks in the store's documented order: every
/// existing supply anchor, in identifier order, and then the meta row.
/// Capacity transactions take one anchor and then the meta row, so no
/// commitment can land between a publication's impact assessment and its
/// write.
async fn lock_publication(
    transaction: &deadpool_postgres::Transaction<'_>,
) -> Result<(), StoreError> {
    transaction
        .execute(
            "SELECT supply_id FROM scheduling_supply ORDER BY supply_id FOR UPDATE",
            &[],
        )
        .await?;
    transaction
        .execute(
            "SELECT 1 FROM scheduling_meta WHERE singleton FOR UPDATE",
            &[],
        )
        .await?;
    Ok(())
}

/// What publishing a policy would do, decided against the deployed state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyPublication {
    /// The policy revision and digest the database serves now. An empty
    /// digest is a database no policy has been published to.
    pub stored_revision: i64,
    pub stored_digest: String,
    /// The candidate's digest.
    pub policy_digest: String,
    /// Whether publishing advances the policy revision: the digest changed.
    pub advances: bool,
}

impl PolicyPublication {
    /// The revision the candidate is served under once published.
    #[must_use]
    pub fn revision(&self) -> i64 {
        if self.advances {
            self.stored_revision + 1
        } else {
            self.stored_revision
        }
    }
}

/// Prove a candidate policy may be published: it contradicts none of the
/// deployed window records, and every offering with standing commitments
/// keeps its service, location, mode, and supply. The check reads and never
/// writes, so a read-only transaction may run it; a publishing transaction
/// runs it after [`lock_publication`], so nothing it read can move before the
/// write.
async fn check_policy_publication(
    transaction: &deadpool_postgres::Transaction<'_>,
    now: DateTime<Utc>,
    policy: &BookingPolicy,
) -> Result<PolicyPublication, StoreError> {
    let policy_digest = policy.policy_digest();
    let row = transaction
        .query_one(
            "SELECT policy_revision, policy_digest FROM scheduling_meta WHERE singleton",
            &[],
        )
        .await?;
    // The candidate policy answers for the window records this deployment
    // already holds.
    refuse_combined_conflicts(policy, &deployed_windows(transaction).await?)?;
    let stored_revision = row.get::<_, i64>(0);
    let stored_digest = row.get::<_, String>(1);
    if stored_digest != policy_digest && !stored_digest.is_empty() {
        let current_document: Option<Value> = transaction
            .query_opt(
                "SELECT policy_document FROM scheduling_policy_revisions \
                 WHERE policy_revision=$1 AND policy_digest=$2",
                &[&stored_revision, &stored_digest],
            )
            .await?
            .and_then(|stored| stored.get(0));
        let Some(current_document) = current_document else {
            return Err(StoreError::PolicyInUse(
                "the current policy document is unavailable; restore its verified backup before publishing a change"
                    .to_owned(),
            ));
        };
        // The historical document and digest are preserved as they were
        // published; only the lifecycle terms governed by the current policy
        // shape are compared.
        let current = retained_policy(current_document)?;
        let active_offerings = transaction
            .query(
                "SELECT offering FROM ( \
                   SELECT c.offering FROM scheduling_claims AS c \
                   WHERE c.state='active' \
                     AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > $1)) \
                   UNION \
                   SELECT a.offering FROM scheduling_claim_allocations AS a \
                   JOIN scheduling_claims AS c ON c.claim_id=a.claim_id \
                   WHERE c.state='active' \
                     AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > $1)) \
                 ) active_offerings ORDER BY offering",
                &[&now],
            )
            .await?;
        for active in active_offerings {
            let offering_id: String = active.get(0);
            let Some(current_offering) = current.offering(&offering_id) else {
                return Err(StoreError::PolicyInUse(format!(
                    "offering {offering_id} has active commitments but is absent from the retained current policy"
                )));
            };
            let retained = policy.offering(&offering_id).is_some_and(|proposed| {
                let same_supply = match (
                    &current_offering.exact_time,
                    &proposed.exact_time,
                    &current_offering.arrival,
                    &proposed.arrival,
                ) {
                    (Some(current), Some(next), None, None) => current.pool == next.pool,
                    (None, None, Some(current), Some(next)) => current.window == next.window,
                    _ => false,
                };
                proposed.service == current_offering.service
                    && proposed.location == current_offering.location
                    && proposed.mode == current_offering.mode
                    && same_supply
            });
            if !retained {
                return Err(StoreError::PolicyInUse(format!(
                    "offering {offering_id} has active commitments and must retain its service, location, mode, and supply"
                )));
            }
        }
    }
    Ok(PolicyPublication {
        advances: stored_digest != policy_digest,
        stored_revision,
        stored_digest,
        policy_digest,
    })
}

/// Publish a checked policy: a changed digest takes the next revision, the
/// same digest retains its revision, and every pool the policy's offerings
/// name is anchored. The caller holds the publication locks.
async fn publish_policy(
    transaction: &deadpool_postgres::Transaction<'_>,
    publication: &PolicyPublication,
    policy: &BookingPolicy,
    pool_ids: &[String],
) -> Result<i64, StoreError> {
    let policy_document = serde_json::to_value(policy).map_err(|_| StoreError::Corrupt)?;
    let revision = publication.revision();
    if publication.advances {
        transaction
            .execute(
                "INSERT INTO scheduling_policy_revisions(\
                 policy_revision, policy_digest, policy_document) VALUES($1,$2,$3)",
                &[&revision, &publication.policy_digest, &policy_document],
            )
            .await?;
        transaction
            .execute(
                "UPDATE scheduling_meta SET policy_revision=$1, policy_digest=$2, \
                 updated_at=now() WHERE singleton",
                &[&revision, &publication.policy_digest],
            )
            .await?;
    }
    for id in pool_ids {
        anchor_supply(transaction, id, "pool").await?;
    }
    Ok(revision)
}

/// The id-keyed policy collections, each with the member an earlier release
/// stored in its place: a list whose entries carried their own `id`.
const LISTED_COLLECTIONS: [(&str, &str); 5] = [
    ("services", "services[*].id"),
    ("offerings", "offerings[*].id"),
    ("holidaySets", "holidaySets[*].id"),
    ("openings", "openings[*].id"),
    ("hooks", "hooks[*].id"),
];

/// The policy one published revision retains, or none when the revision or
/// its document is absent.
async fn retained_revision(
    client: &impl DeadpoolGenericClient,
    policy_revision: i64,
) -> Result<Option<BookingPolicy>, StoreError> {
    client
        .query_opt(
            "SELECT policy_document FROM scheduling_policy_revisions \
             WHERE policy_revision=$1",
            &[&policy_revision],
        )
        .await?
        .and_then(|row| row.get::<_, Option<Value>>(0))
        .map(retained_policy)
        .transpose()
}

/// Read a retained policy document without reinterpreting its stored members.
///
/// A document that holds a member this release removed, or a collection in
/// the list form an earlier release stored, is reported as stored by an
/// earlier release, not as corrupt, and stays refused.
fn retained_policy(document: Value) -> Result<BookingPolicy, StoreError> {
    let earlier_release_member = earlier_release_member(&document);
    match serde_json::from_value::<BookingPolicy>(document) {
        Ok(policy) => policy.normalize_retained().ok_or(StoreError::Corrupt),
        Err(_) => Err(
            earlier_release_member.map_or(StoreError::Corrupt, |member| {
                StoreError::StoredByEarlierRelease { member }
            }),
        ),
    }
}

/// The first member that marks a document as stored by an earlier release.
/// The removed holiday-set member is named first because it is the more
/// specific of the two.
fn earlier_release_member(document: &Value) -> Option<&'static str> {
    let holds_removed_member = document
        .get("holidaySets")
        .and_then(Value::as_array)
        .is_some_and(|sets| sets.iter().any(|set| set.get("because").is_some()));
    if holds_removed_member {
        return Some("holidaySets[*].because");
    }
    LISTED_COLLECTIONS
        .iter()
        .find(|(collection, _)| document.get(*collection).is_some_and(Value::is_array))
        .map(|(_, member)| *member)
}

/// The combined policy-by-records contradictions a database write refuses.
///
/// `BookingPolicy::check_window_records` stays the single implementation
/// of the rules; this narrows its findings to the ones that are a genuine
/// disagreement between the two sides. Two of its reasons name an absence
/// instead:
///
/// - `UnknownWindow` is a policy that references a window the deployment has
///   not published yet. That is the ordinary bootstrap order, and the runtime
///   already refuses each admission on such an offering loudly, so a write
///   must not be held hostage to it.
/// - `UnknownOffering` is a deployed window whose offering this publication
///   retires. Refusing it would make an arrival offering impossible to
///   withdraw, since the window records could only be removed afterwards.
///   A window resource requirement's offering is no exception: the
///   reservation the window holds through it is an active commitment, so the
///   publication is refused as `PolicyInUse` instead, and a records apply
///   that reserves through an unknown offering is refused when it reserves.
///
/// Everything that remains is a statement one side makes that the other
/// contradicts, and no ordering of the two writes makes it safe. In
/// particular `SharedSupplyUnpartitioned`, where a pool staffs a window and
/// also backs an exact-time offering: the two modes lock different anchors,
/// so their capacity transactions never serialize and the ledger cannot see
/// that it sold the same people twice.
fn combined_conflicts(
    policy: &BookingPolicy,
    windows: &[PublishedWindow],
) -> Vec<BookingDiagnostic> {
    policy
        .check_window_records(windows)
        .into_iter()
        .filter(|finding| {
            !matches!(
                finding.reason,
                PolicyCheckReason::UnknownWindow | PolicyCheckReason::UnknownOffering
            )
        })
        .collect()
}

/// Anchor one supply identifier under the kind that claims it.
///
/// The pool anchors and the window anchors are written by two independent
/// publish paths into one table keyed by the identifier, and the two
/// namespaces are authored separately. Both paths write it through here, so
/// an identifier the other kind already holds is refused by name at the
/// second of them rather than aborting the transaction on the primary key or
/// silently leaving the other kind's row standing. A row of the same kind is
/// left exactly as it is: republishing a policy re-anchors its pools, and
/// that is a no-op, not a conflict.
async fn anchor_supply(
    transaction: &deadpool_postgres::Transaction<'_>,
    supply_id: &str,
    kind: &str,
) -> Result<(), StoreError> {
    let anchored: String = transaction
        .query_one(
            "INSERT INTO scheduling_supply(supply_id, kind) VALUES($1,$2) \
             ON CONFLICT(supply_id) DO UPDATE SET kind=scheduling_supply.kind \
             RETURNING kind",
            &[&supply_id, &kind],
        )
        .await?
        .get(0);
    if anchored != kind {
        return Err(StoreError::SupplyIdentifierCollision(format!(
            "{supply_id} already anchors {anchored} supply and cannot also anchor a {kind}"
        )));
    }
    Ok(())
}

/// The window records the deployment currently holds, in identifier order.
async fn deployed_windows(
    transaction: &deadpool_postgres::Transaction<'_>,
) -> Result<Vec<PublishedWindow>, StoreError> {
    transaction
        .query(
            "SELECT window_record FROM scheduling_windows ORDER BY window_id",
            &[],
        )
        .await?
        .iter()
        .map(|row| {
            serde_json::from_value::<PublishedWindow>(row.get(0)).map_err(|_| StoreError::Corrupt)
        })
        .collect()
}

/// The refusal carrying every contradiction, or `Ok(())` when there is none.
fn refuse_combined_conflicts(
    policy: &BookingPolicy,
    windows: &[PublishedWindow],
) -> Result<(), StoreError> {
    let conflicts = combined_conflicts(policy, windows);
    if conflicts.is_empty() {
        return Ok(());
    }
    Err(StoreError::CombinedInvariant(
        conflicts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    ))
}

/// Replay a stored attempt: the same key with a different payload is
/// refused as reused, an erased receipt as expired, and a retained one is
/// answered exactly as it was.
async fn replay_stored_attempt(
    transaction: &deadpool_postgres::Transaction<'_>,
    commitment: &Commitment<'_>,
    scope: &str,
) -> Result<Option<ReplayOutcome>, StoreError> {
    let row = transaction
        .query_opt(
            "SELECT request_hash, state, status_code, receipt, expires_at, erased_at \
             FROM scheduling_attempts WHERE key_reference=$1",
            &[&commitment.key_reference(scope)],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stored_hash: String = row.get(0);
    let expires_at: DateTime<Utc> = row.get(4);
    let erased_at: Option<DateTime<Utc>> = row.get(5);
    let receipt: Option<Value> = row.get(3);
    // A different payload under a stored key is a reuse whether or not the
    // answer is still held: the caller is told the key is not theirs to
    // re-aim before being told the answer is gone.
    if stored_hash != commitment.request_hash {
        return Ok(Some(ReplayOutcome::Refused(CommitError::KeyReused)));
    }
    let Some(receipt) = receipt.filter(|_| erased_at.is_none() && expires_at > commitment.now)
    else {
        return Ok(Some(ReplayOutcome::Refused(CommitError::KeyExpired)));
    };
    let claim_id = if let Some(claim) = receipt.get("claim") {
        Some(
            claim
                .get("claimId")
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(StoreError::Corrupt)?,
        )
    } else if receipt.is_null() {
        // Hold release answers 204 without a body. Its internal scope binds
        // the claim, including when refusal recording reconciles a replay.
        scope
            .strip_prefix("hold:")
            .and_then(|id| id.strip_suffix(":release"))
            .map(|id| Uuid::parse_str(id).map_err(|_| StoreError::Corrupt))
            .transpose()?
    } else {
        None
    };
    if let Some(claim_id) = claim_id {
        // The receipt is the verified owner's, and for an assisted claim
        // only under the same source-bound manager: the request hash covers
        // the manager selector, not the manager a grant signs.
        let owned = transaction
            .claim_in_transaction(claim_id)
            .await?
            .is_some_and(|claim| {
                claim.is_owned_by(commitment.actor_issuer, commitment.actor_subject)
                    && claim.source_manager == commitment.source_manager
            });
        if !owned {
            return Ok(Some(ReplayOutcome::Refused(CommitError::Unauthorized)));
        }
    }
    Ok(Some(ReplayOutcome::Replay {
        status_code: u16::try_from(row.get::<_, i32>(2)).unwrap_or(500),
        receipt,
    }))
}

/// Mint reminder intents for a freshly committed appointment: one outbox
/// row per authored offset whose due time is still ahead. An offset already
/// past mints nothing, because a reminder about the past is noise, not a
/// notice.
async fn mint_reminders(
    transaction: &deadpool_postgres::Transaction<'_>,
    claim: &ClaimRow,
    offering: &registry_booking_core::OfferingPolicy,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    for reminder in &offering.reminders {
        let minutes = reminder.offset_minutes;
        let Some(due_at) = claim
            .displayed_start
            .checked_sub_signed(TimeDelta::minutes(i64::from(minutes)))
        else {
            continue;
        };
        if due_at <= now {
            continue;
        }
        transaction
            .execute(
                "INSERT INTO scheduling_outbox(outbox_id, purpose, generation, state, \
                 attempt, next_attempt_at, claim_id, appointment_revision, due_at, payload, event_product) \
                 VALUES($1,'reminder',1,'pending',0,$4,$2,$3,$4,$5,'booking')",
                &[
                    &Uuid::new_v4(),
                    &claim.claim_id,
                    &claim.revision,
                    &due_at,
                    &json!({
                        "appointmentId": claim.claim_id,
                        "revision": claim.revision,
                        "offering": offering.id,
                        "start": claim.displayed_start,
                        "minutesBefore": minutes,
                    }),
                ],
            )
            .await?;
    }
    Ok(())
}

fn confirmation_payload(claim: &ClaimRow, policy_revision: i64) -> Value {
    json!({
        "appointmentId": claim.claim_id,
        "revision": claim.revision,
        "offering": claim.offering,
        "start": claim.displayed_start,
        "end": claim.displayed_end,
        "policyRevision": policy_revision,
    })
}

/// The durable success receipt retains every value the public projection
/// cannot recover from a claim alone. In particular, whether `supply_id` was
/// a pool member must survive a later policy mode change or removal.
fn claim_receipt(
    kind: &str,
    claim: &ClaimRow,
    resource_is_member: bool,
    policy_revision: i64,
) -> Value {
    json!({
        "kind": kind,
        "claim": claim,
        "resource": resource_is_member.then(|| claim.supply_id.clone()),
        "manager": claim.source_manager.as_ref().map(|_| "bookingManager"),
        "policyRevision": policy_revision,
    })
}

pub(crate) async fn replace_facts_in_transaction(
    transaction: &deadpool_postgres::Transaction<'_>,
    project_id: &str,
    facts: &BookingFacts,
    expected: Option<&ActivePackage<'_>>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), StoreError> {
    if facts
        .pools
        .iter()
        .flat_map(|pool| &pool.members)
        .any(|member| {
            member
                .availability
                .as_ref()
                .is_some_and(|availability| !availability.is_valid())
        })
    {
        return Err(StoreError::CombinedInvariant(
            "resource availability requires at most 256 positive intervals per list, each spanning at most 3650 days".to_owned(),
        ));
    }
    // Take every supply anchor before reading a claim. A capacity
    // transaction holds its own anchor from its snapshot until it commits,
    // so holding all of them means no commitment is mid-evaluation against
    // members this swap is about to delete, and a claim written a moment
    // later is seen by the guard below rather than stranded behind it. A
    // capacity transaction takes exactly one anchor and this one takes them
    // in the anchor's own order, so the two cannot cycle.
    transaction
        .execute(
            "SELECT supply_id FROM scheduling_supply ORDER BY supply_id FOR UPDATE",
            &[],
        )
        .await?;
    let meta = transaction
        .query_one(
            "SELECT scheduling_id, policy_revision, policy_digest FROM scheduling_meta \
             WHERE singleton FOR UPDATE",
            &[],
        )
        .await?;
    if let Some(expected) = expected {
        check_active_package_in(&**transaction, expected).await?;
    }
    if meta.get::<_, String>(0) != project_id {
        return Err(StoreError::DeploymentIdentity);
    }
    // The incoming records answer to the policy deployed now, the same pair
    // the authoring tool checks together offline. An empty digest is a
    // deployment whose records are being seeded before any policy exists,
    // and there is nothing yet for them to contradict.
    let policy_digest: String = meta.get(2);
    let policy_revision: i64 = meta.get(1);
    let deployed_policy = if policy_digest.is_empty() {
        None
    } else {
        let document: Option<Value> = transaction
            .query_opt(
                "SELECT policy_document FROM scheduling_policy_revisions \
                 WHERE policy_revision=$1 AND policy_digest=$2",
                &[&policy_revision, &policy_digest],
            )
            .await?
            .and_then(|stored| stored.get(0));
        let Some(document) = document else {
            return Err(StoreError::CombinedInvariant(
                "the deployed policy document is unavailable; restore its verified backup before replacing the records"
                    .to_owned(),
            ));
        };
        let policy = retained_policy(document)?;
        refuse_combined_conflicts(&policy, &facts.windows)?;
        Some(policy)
    };
    let occupied = occupied_resources_changed_by(transaction, facts).await?;
    if !occupied.is_empty() {
        return Err(StoreError::FactsInUse(occupied.join(", ")));
    }
    let current_windows = deployed_windows(transaction).await?;
    let revision_heads = transaction
        .query(
            "SELECT window_id, window_record FROM scheduling_window_revision_heads ORDER BY window_id",
            &[],
        )
        .await?
        .iter()
        .map(|row| {
            let window_id: String = row.get(0);
            let record: Value = row.get(1);
            let window = PublishedWindow::deserialize(&record).map_err(|_| StoreError::Corrupt)?;
            if window.id != window_id {
                return Err(StoreError::Corrupt);
            }
            Ok((window_id, WindowRevisionHead { window, record }))
        })
        .collect::<Result<HashMap<_, _>, _>>()?;
    for proposed in &facts.windows {
        let Some(head) = revision_heads.get(&proposed.id) else {
            continue;
        };
        if proposed.revision <= head.window.revision
            && !same_window_revision(proposed, &head.window)
        {
            return Err(StoreError::WindowRevision {
                window: proposed.id.clone(),
                current: head.window.revision,
                proposed: proposed.revision,
            });
        }
    }
    let now = Utc::now();
    let rows = transaction
        .query(
            "SELECT c.claim_id, c.offering, c.supply_id, c.kind, c.channel, \
             c.occupied_start, c.occupied_end, c.units, c.duplicate_key, c.hold_expires_at \
             FROM scheduling_claims AS c \
             JOIN scheduling_supply AS s ON s.supply_id=c.supply_id \
             WHERE s.kind='window' AND c.state='active' \
               AND (c.kind='booking' OR (c.kind='hold' AND c.hold_expires_at > $1)) \
             ORDER BY c.occupied_start",
            &[&now],
        )
        .await?;
    let reductions = assess_window_record_impact(
        &current_windows,
        &facts.windows,
        &snapshot_from_rows(rows),
        now,
    );
    if !reductions.is_empty() {
        let details = reductions
            .iter()
            .map(|reduction| {
                format!(
                    "{}:{} has {} committed units but proposes {}",
                    reduction.window,
                    reduction
                        .channel
                        .map_or("total", |channel| channel.as_str()),
                    reduction.committed_units,
                    reduction.proposed_units
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(StoreError::FactsInUse(details));
    }
    transaction
        .execute("DELETE FROM scheduling_pool_members", &[])
        .await?;
    transaction
        .execute("DELETE FROM scheduling_pools", &[])
        .await?;
    transaction
        .execute("DELETE FROM scheduling_locations", &[])
        .await?;
    transaction
        .execute("DELETE FROM scheduling_exceptions", &[])
        .await?;
    transaction
        .execute("DELETE FROM scheduling_windows", &[])
        .await?;
    transaction
        .execute("DELETE FROM scheduling_supply WHERE kind='window'", &[])
        .await?;
    for location in &facts.locations {
        transaction
            .execute(
                "INSERT INTO scheduling_locations(location_id, timezone) VALUES($1,$2)",
                &[&location.id, &location.timezone],
            )
            .await?;
    }
    for pool in &facts.pools {
        transaction
            .execute(
                "INSERT INTO scheduling_pools(pool_id) VALUES($1)",
                &[&pool.id],
            )
            .await?;
        for member in &pool.members {
            let availability = member
                .availability
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| StoreError::Corrupt)?;
            transaction
                .execute(
                    "INSERT INTO scheduling_pool_members(resource_id, pool_id, capabilities, \
                     available, capacity_units, availability) VALUES($1,$2,$3,$4,$5,$6)",
                    &[
                        &member.resource_id,
                        &pool.id,
                        &member.capabilities,
                        &member.available,
                        &i32::try_from(member.capacity_units).map_err(|_| StoreError::Corrupt)?,
                        &availability,
                    ],
                )
                .await?;
        }
    }
    for window in &facts.windows {
        // A replay at the same revision keeps the exact retained JSON,
        // including the subquota array's order before authors used maps.
        let record = if let Some(head) = revision_heads
            .get(&window.id)
            .filter(|head| head.window.revision == window.revision)
        {
            Cow::Borrowed(&head.record)
        } else {
            Cow::Owned(serde_json::to_value(window).map_err(|_| StoreError::Corrupt)?)
        };
        transaction
            .execute(
                "INSERT INTO scheduling_windows(window_id, window_record) VALUES($1,$2)",
                &[&window.id, record.as_ref()],
            )
            .await?;
        anchor_supply(transaction, &window.id, "window").await?;
        transaction
            .execute(
                "INSERT INTO scheduling_window_revision_heads(window_id, window_record, updated_at) \
                 VALUES($1,$2,now()) \
                 ON CONFLICT(window_id) DO UPDATE SET window_record=EXCLUDED.window_record, \
                 updated_at=EXCLUDED.updated_at",
                &[&window.id, record.as_ref()],
            )
            .await?;
    }
    for exception in &facts.exceptions {
        let kind = match exception.kind {
            registry_booking_core::ExceptionRecordKind::Closure => "closure",
            registry_booking_core::ExceptionRecordKind::Opening => "opening",
        };
        transaction
            .execute(
                "INSERT INTO scheduling_exceptions(exception_id, location, kind, date, \
                 start_time, end_time, reopens, authority) \
                 VALUES($1,$2,$3,$4::text::date,$5,$6,$7,$8)",
                &[
                    &exception.id,
                    &exception.location,
                    &kind,
                    &exception.date,
                    &exception.start_time,
                    &exception.end_time,
                    &exception.reopens,
                    &exception.authority,
                ],
            )
            .await?;
    }
    replace_window_resource_claims(
        transaction,
        facts,
        &revision_heads,
        deployed_policy.as_ref(),
        policy_revision,
        now,
        busy_source_bindings,
    )
    .await?;
    // The records revision moves last, inside the same transaction that
    // holds every supply anchor: a capacity transaction that acquires its
    // anchor after this commit reads the new revision and refuses to
    // evaluate against the resolved-before facts it carried in.
    transaction
        .execute(
            "UPDATE scheduling_meta SET facts_revision = facts_revision + 1, \
             updated_at=now() WHERE singleton",
            &[],
        )
        .await?;
    Ok(())
}

struct WindowRevisionHead {
    window: PublishedWindow,
    record: Value,
}

/// A retained window can be authored with its subquotas in any order. Keep
/// the same-revision guard over every other part of the window and require
/// distinct quota identifiers when comparing a permutation.
fn same_window_revision(proposed: &PublishedWindow, current: &PublishedWindow) -> bool {
    if proposed == current {
        return true;
    }
    if proposed.revision != current.revision || proposed.subquotas.len() != current.subquotas.len()
    {
        return false;
    }
    let mut proposed = proposed.clone();
    let mut current = current.clone();
    for window in [&mut proposed, &mut current] {
        window
            .subquotas
            .sort_unstable_by(|left, right| left.id.cmp(&right.id));
    }
    current
        .subquotas
        .windows(2)
        .all(|pair| pair[0].id != pair[1].id)
        && proposed == current
}

struct ResolvedParentRequirement<'a> {
    offering: &'a registry_booking_core::OfferingPolicy,
    exact: &'a registry_booking_core::ExactTimeOffering,
    members: &'a [PoolMember],
    open: Vec<CalendarInterval>,
    closures: Vec<CalendarInterval>,
    resource: Option<&'a str>,
    units: u32,
}

/// One physical requirement a parent claim reserves for a whole published
/// window.
struct ParentRequirement<'a> {
    requirement: &'a str,
    offering: &'a str,
    resource: Option<&'a str>,
    units: u32,
}

/// A parent claim and the span and requirements it reserves once on behalf
/// of every booking it serves. `subject` names it in refusals.
struct ParentReservation<'a> {
    claim_id: Uuid,
    subject: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    requirements: &'a [ParentRequirement<'a>],
}

/// Reserve a parent's physical requirements through the claim-allocation
/// ledger, under the same supply locks and evaluator as an exact-time bundle,
/// replacing whatever the parent held before.
async fn replace_parent_allocations(
    transaction: &deadpool_postgres::Transaction<'_>,
    parent: &ParentReservation<'_>,
    facts: &BookingFacts,
    policy: &BookingPolicy,
    policy_revision: i64,
    now: DateTime<Utc>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), StoreError> {
    let subject = &parent.subject;
    let duration = parent.end.signed_duration_since(parent.start);
    let duration_seconds = duration.num_seconds();
    if duration.subsec_nanos() != 0 || duration_seconds <= 0 || duration_seconds % 60 != 0 {
        return Err(StoreError::CombinedInvariant(format!(
            "{subject} must span whole positive minutes"
        )));
    }
    let duration_minutes = u32::try_from(duration_seconds / 60).map_err(|_| StoreError::Corrupt)?;
    let mut resolved = Vec::with_capacity(parent.requirements.len());
    for requirement in parent.requirements {
        let offering = policy.offering(requirement.offering).ok_or_else(|| {
            StoreError::CombinedInvariant(format!(
                "{subject} requirement {} names unknown offering {}",
                requirement.requirement, requirement.offering
            ))
        })?;
        let exact = offering.exact_time.as_ref().ok_or_else(|| {
            StoreError::CombinedInvariant(format!(
                "{subject} requirement {} is not exact-time",
                requirement.requirement
            ))
        })?;
        let pool = facts.pool(&exact.pool).ok_or_else(|| {
            StoreError::CombinedInvariant(format!(
                "{subject} requirement {} names unavailable pool {}",
                requirement.requirement, exact.pool
            ))
        })?;
        let location = facts.location(&offering.location).ok_or_else(|| {
            StoreError::CombinedInvariant(format!(
                "{subject} requirement {} names unavailable location {}",
                requirement.requirement, offering.location
            ))
        })?;
        let exceptions = facts
            .exceptions
            .iter()
            .filter(|exception| exception.location == offering.location)
            .map(|exception| exception.borrowed())
            .collect::<Vec<_>>();
        let open =
            location_open_intervals(policy, &offering.location, &location.timezone, &exceptions)
                .map_err(|error| StoreError::CombinedInvariant(error.to_string()))?;
        let closures = location_closure_intervals(facts, &offering.location, &location.timezone)
            .map_err(|error| StoreError::CombinedInvariant(error.to_string()))?;
        resolved.push(ResolvedParentRequirement {
            offering,
            exact,
            members: &pool.members,
            open,
            closures,
            resource: requirement.resource,
            units: requirement.units,
        });
    }
    let lines = resolved
        .iter()
        .enumerate()
        .map(|(index, line)| BundleSupplyLine {
            requirement_id: if index == 0 {
                "primary".to_owned()
            } else {
                format!("additional:{}", index - 1)
            },
            offering: line.offering,
            exact: line.exact,
            members: line.members,
            open: &line.open,
            closures: &line.closures,
            resource: line.resource,
            stored_resource: true,
            units: line.units,
        })
        .collect::<Vec<_>>();
    let primary = resolved.first().ok_or(StoreError::Corrupt)?;
    let request = registry_booking_core::AdmissionRequest {
        offering: primary.offering.id.clone(),
        start: parent.start,
        duration_minutes: Some(duration_minutes),
        resource: primary.resource.map(str::to_owned),
        resource_units: primary.units,
        additional_allocations: resolved
            .iter()
            .skip(1)
            .map(|line| AdditionalAllocationRequest {
                offering: line.offering.id.clone(),
                resource: line.resource.map(str::to_owned),
                units: line.units,
            })
            .collect(),
        party: None,
        manager: None,
        channel: None,
        duplicate_key: None,
        policy_revision: u64::try_from(policy_revision).map_err(|_| StoreError::Corrupt)?,
        window_revision: None,
        capabilities: Vec::new(),
        prerequisites: Vec::new(),
        external_references: Vec::new(),
        party_references: Vec::new(),
    };
    let mut snapshot =
        lock_bundle_and_snapshot(transaction, &lines, &request, now, busy_source_bindings)
            .await
            .map_err(|error| {
                StoreError::FactsInUse(format!("{subject} physical allocation refused: {error}"))
            })?;
    // The parent may already own allocations while its safe source
    // revision is being replaced. Exclude only that stable parent claim.
    let parent_id = parent.claim_id.to_string();
    snapshot.claims.retain(|claim| claim.id != parent_id);
    let contexts = lines
        .iter()
        .map(|line| ExactTimeBundleLineContext {
            requirement_id: line.requirement_id.clone(),
            offering: line.offering,
            exact: line.exact,
            members: line.members,
            open: line.open,
            closures: line.closures,
            resource: line.resource,
            stored_resource: line.stored_resource,
            units: line.units,
        })
        .collect::<Vec<_>>();
    let physical = evaluate_exact_time_physical_bundle(
        &ExactTimeBundleContext {
            lines: &contexts,
            snapshot: &snapshot,
            policy_revision: u64::try_from(policy_revision).map_err(|_| StoreError::Corrupt)?,
            now,
            exclude_reservation: Some(&parent_id),
            confirming_hold: false,
            limits: AllocationLimits {
                maximum_requirements: registry_booking_core::MAXIMUM_ALLOCATION_REQUIREMENTS,
                maximum_units_per_requirement: registry_booking_core::MAXIMUM_RESOURCE_UNITS,
                maximum_candidate_resources: 4_096,
                maximum_standing_allocations: MAXIMUM_CAPACITY_SNAPSHOT_ROWS,
            },
        },
        parent.start,
        duration_minutes,
    );
    let admission = match physical {
        Ok(admission) => admission,
        Err(BundleEvaluationError::Allocation(AllocationError::SnapshotTooLarge { .. })) => {
            return Err(StoreError::CapacitySnapshotTooLarge)
        }
        Err(error) => {
            return Err(StoreError::FactsInUse(format!(
                "{subject} physical allocation refused: {error}"
            )))
        }
    };
    let stored = stored_bundle_allocations(&admission, &lines)?;
    transaction
        .replace_claim_allocations(parent.claim_id, &stored)
        .await
}

/// Reserve each published window's physical `resources` once, through one
/// parent claim per window that every booking in the window shares. Bookings
/// carry only units; the parent carries the room, facilitator, or equipment,
/// so its allocations conflict with exact bookings and other parents under
/// the same supply locks. A parent is recomputed only when its window record
/// changed, so an unchanged window keeps what it holds across policy
/// publications and records applies alike, as an exact booking keeps its
/// allocations, and every parent that moves or goes away releases its
/// allocations before any other parent reserves.
#[allow(clippy::too_many_arguments)]
async fn replace_window_resource_claims(
    transaction: &deadpool_postgres::Transaction<'_>,
    facts: &BookingFacts,
    prior_records: &HashMap<String, WindowRevisionHead>,
    policy: Option<&BookingPolicy>,
    policy_revision: i64,
    now: DateTime<Utc>,
    busy_source_bindings: &std::collections::BTreeMap<String, Vec<String>>,
) -> Result<(), StoreError> {
    let existing = transaction
        .query(
            "SELECT supply_id, claim_id FROM scheduling_claims \
             WHERE kind='window' ORDER BY supply_id",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| (row.get::<_, String>(0), row.get::<_, Uuid>(1)))
        .collect::<std::collections::BTreeMap<_, _>>();
    for (window_id, claim_id) in &existing {
        let reserves = facts
            .windows
            .iter()
            .any(|window| &window.id == window_id && !window.resources.is_empty());
        if reserves {
            continue;
        }
        transaction
            .replace_claim_allocations(*claim_id, &[])
            .await?;
        transaction
            .execute(
                "DELETE FROM scheduling_claims WHERE claim_id=$1 AND kind='window'",
                &[claim_id],
            )
            .await?;
    }
    let mut changed = Vec::new();
    for window in facts
        .windows
        .iter()
        .filter(|window| !window.resources.is_empty())
    {
        let policy = policy.ok_or_else(|| {
            StoreError::CombinedInvariant("window resources require a deployed policy".to_owned())
        })?;
        let offering = policy.offering(&window.offering).ok_or_else(|| {
            StoreError::CombinedInvariant(format!(
                "window {} reserves resources for unknown offering {}",
                window.id, window.offering
            ))
        })?;
        let prior = existing.get(&window.id);
        // The records swap has already required changed window definitions
        // to advance the revision.
        let unchanged = prior.is_some()
            && prior_records
                .get(&window.id)
                .is_some_and(|head| head.window.revision == window.revision);
        let claim_id = prior.copied().unwrap_or_else(Uuid::new_v4);
        let revision = i64::try_from(window.revision).map_err(|_| StoreError::Corrupt)?;
        let written = transaction
            .execute(
                "INSERT INTO scheduling_claims( \
                    claim_id, kind, state, offering, \
                    operational_service, operational_location, operational_mode, supply_id, \
                    displayed_start, displayed_end, occupied_start, occupied_end, units, revision, \
                    policy_revision, actor, external_references, party_references) \
                 VALUES($1,'window','active',$2,$3,$4,'arrival-window',$5,$6,$7,$6,$7,1,$8,$9,'records','[]','[]') \
                 ON CONFLICT(claim_id) DO UPDATE SET offering=EXCLUDED.offering, \
                    operational_service=EXCLUDED.operational_service, \
                    operational_location=EXCLUDED.operational_location, \
                    displayed_start=EXCLUDED.displayed_start, displayed_end=EXCLUDED.displayed_end, \
                    occupied_start=EXCLUDED.occupied_start, occupied_end=EXCLUDED.occupied_end, \
                    revision=EXCLUDED.revision, policy_revision=EXCLUDED.policy_revision, \
                    changed_at=now() \
                 WHERE scheduling_claims.kind='window' \
                   AND scheduling_claims.supply_id=EXCLUDED.supply_id",
                &[
                    &claim_id,
                    &window.offering,
                    &offering.service,
                    &offering.location,
                    &window.id,
                    &window.start,
                    &window.end,
                    &revision,
                    &policy_revision,
                ],
            )
            .await?;
        if written != 1 {
            return Err(StoreError::Corrupt);
        }
        if !unchanged {
            transaction.replace_claim_allocations(claim_id, &[]).await?;
            changed.push((claim_id, window));
        }
    }
    let Some(policy) = policy else {
        return Ok(());
    };
    for (claim_id, window) in changed {
        let requirements = window
            .resources
            .iter()
            .map(|requirement| ParentRequirement {
                requirement: &requirement.requirement,
                offering: &requirement.offering,
                resource: requirement.resource.as_deref(),
                units: requirement.units,
            })
            .collect::<Vec<_>>();
        replace_parent_allocations(
            transaction,
            &ParentReservation {
                claim_id,
                subject: format!("window {}", window.id),
                start: window.start,
                end: window.end,
                requirements: &requirements,
            },
            facts,
            policy,
            policy_revision,
            now,
            busy_source_bindings,
        )
        .await?;
    }
    Ok(())
}

/// The currently known resources live allocations occupy that the incoming
/// records move between pools. Physical loss is representable: removing a
/// member leaves its child allocation intact, reports a current shortage, and
/// blocks new use until stock returns. Moving a present member would instead
/// change which independently locked pool sells it, so remains refused.
async fn occupied_resources_changed_by(
    transaction: &deadpool_postgres::Transaction<'_>,
    facts: &BookingFacts,
) -> Result<Vec<String>, StoreError> {
    let incoming: HashMap<&str, &str> = facts
        .pools
        .iter()
        .flat_map(|pool| {
            pool.members
                .iter()
                .map(move |member| (member.resource_id.as_str(), pool.id.as_str()))
        })
        .collect();
    let rows = transaction
        .query(
            "SELECT DISTINCT a.resource_id, m.pool_id FROM scheduling_claim_allocations AS a \
             JOIN scheduling_claims AS c ON c.claim_id = a.claim_id \
             JOIN scheduling_pool_members AS m ON m.resource_id = a.resource_id \
             WHERE c.state='active' \
               AND (c.kind IN ('booking','window') OR (c.kind='hold' AND c.hold_expires_at > now())) \
             ORDER BY a.resource_id",
            &[],
        )
        .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let resource: String = row.get(0);
            let current_pool: String = row.get(1);
            match incoming.get(resource.as_str()) {
                Some(incoming_pool) if *incoming_pool == current_pool => None,
                Some(incoming_pool) => {
                    Some(format!("{resource} from {current_pool} to {incoming_pool}"))
                }
                None => None,
            }
        })
        .collect())
}

/// A claim about to be written.
struct NewClaim<'c> {
    claim_id: Uuid,
    kind: LedgerKind,
    state: ClaimState,
    offering: &'c str,
    operational_service: &'c str,
    operational_location: &'c str,
    operational_mode: registry_booking_core::BookingMode,
    supply_id: &'c str,
    channel: Option<&'c str>,
    displayed_start: DateTime<Utc>,
    displayed_end: DateTime<Utc>,
    occupied_start: DateTime<Utc>,
    occupied_end: DateTime<Utc>,
    units: i32,
    party: Option<PartyCounts>,
    party_references: &'c [PartyReference],
    source_manager: Option<&'c SourceBoundManager>,
    duplicate_key: Option<&'c str>,
    external_references: &'c [ExternalReference],
    hold_expires_at: Option<DateTime<Utc>>,
    revision: i64,
    policy_revision: i64,
    actor: &'c str,
    owner_issuer: &'c str,
    owner_subject: &'c str,
    reason: Option<&'c str>,
}

/// A claim about to move to a new time or resource.
struct ClaimMove<'c> {
    claim_id: Uuid,
    supply_id: &'c str,
    displayed_start: DateTime<Utc>,
    displayed_end: DateTime<Utc>,
    occupied_start: DateTime<Utc>,
    occupied_end: DateTime<Utc>,
    channel: Option<&'c str>,
    units: i32,
    party: Option<PartyCounts>,
    policy_revision: i64,
    next_revision: i64,
}

/// The private statement-set the capacity transactions run. Holding these on
/// a trait keeps every multi-step method on `Transaction` without exposing
/// the transaction handle itself.
#[async_trait::async_trait]
trait CapacityStatements {
    async fn lock_supply(&self, supply_ids: &[String]) -> Result<(), StoreError>;
    async fn insert_claim(&self, claim: &NewClaim<'_>) -> Result<ClaimRow, StoreError>;
    async fn insert_claim_allocations(
        &self,
        claim_id: Uuid,
        allocations: &[NewClaimAllocation<'_>],
    ) -> Result<(), StoreError>;
    async fn replace_claim_allocations(
        &self,
        claim_id: Uuid,
        allocations: &[NewClaimAllocation<'_>],
    ) -> Result<(), StoreError>;
    async fn close_claim(
        &self,
        claim_id: Uuid,
        state: ClaimState,
        reason: Option<&str>,
        observed_revision: i64,
    ) -> Result<bool, StoreError>;
    /// Move an active booking to a new time or resource under the revision
    /// the mover observed. `false` means a concurrent writer changed the
    /// claim first and this transaction's whole decision is superseded.
    async fn move_claim(
        &self,
        movement: &ClaimMove<'_>,
        observed_revision: i64,
    ) -> Result<bool, StoreError>;
    async fn insert_history(
        &self,
        claim_id: Uuid,
        revision: i64,
        kind: &str,
        occurred_at: DateTime<Utc>,
        actor: &str,
        detail: Value,
    ) -> Result<(), StoreError>;
    async fn insert_outbox(
        &self,
        purpose: &str,
        claim_id: Uuid,
        appointment_revision: i64,
        due_at: DateTime<Utc>,
        payload: Value,
    ) -> Result<(), StoreError>;
    /// Cancel the appointment's reminders no attempt has started on, so the
    /// dispatcher never claims them (INT-02).
    async fn cancel_unsent_reminders(&self, claim_id: Uuid) -> Result<(), StoreError>;
    /// Write the receipt this commitment answers a replay with. The key is
    /// claimed here, at the end of the transaction, so a writer who finds it
    /// already taken is refused rather than failed.
    async fn insert_attempt(
        &self,
        attempt_id: Uuid,
        commitment: &Commitment<'_>,
        scope: &str,
        state: AttemptState,
        status_code: u16,
        receipt: Value,
    ) -> Result<(), CommitError>;
    async fn claim_in_transaction(&self, claim_id: Uuid) -> Result<Option<ClaimRow>, StoreError>;
    /// Take transaction-scoped advisory locks for every `(offering, duplicate_key)`
    /// pair checked by this commitment, in strictly ascending advisory-key order.
    async fn lock_duplicate_keys(
        &self,
        offerings: &[String],
        duplicate_key: &str,
    ) -> Result<(), StoreError>;
    /// Take the caller's hold-ceiling lock, then count the holds it has open.
    ///
    /// The lock is the reason the count means anything. A commitment locks the
    /// supply anchor it is about to draw from, but the ceiling bounds the
    /// caller across every pool, and two holds on two pools lock two different
    /// rows. Without a lock scoped to the caller, two concurrent holds each
    /// read the same under-ceiling count and both write, so a caller admitted
    /// two holds can end up holding three. The count and the lock are one
    /// method so neither can be taken without the other.
    async fn lock_caller_and_count_active_holds(
        &self,
        issuer: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError>;
}

#[async_trait::async_trait]
impl CapacityStatements for deadpool_postgres::Transaction<'_> {
    async fn lock_supply(&self, supply_ids: &[String]) -> Result<(), StoreError> {
        let rows = self
            .query(
                "SELECT supply_id FROM scheduling_supply WHERE supply_id = ANY($1) \
                 ORDER BY supply_id FOR UPDATE",
                &[&supply_ids],
            )
            .await?;
        if rows.len() != supply_ids.len() {
            let anchored: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
            let missing: Vec<&str> = supply_ids
                .iter()
                .map(String::as_str)
                .filter(|wanted| !anchored.iter().any(|found| found == wanted))
                .collect();
            return Err(StoreError::UnanchoredSupply(missing.join(", ")));
        }
        Ok(())
    }

    async fn insert_claim(&self, claim: &NewClaim<'_>) -> Result<ClaimRow, StoreError> {
        let kind = match claim.kind {
            LedgerKind::Booking => "booking",
            LedgerKind::Hold => "hold",
            LedgerKind::Window => "window",
        };
        let recipient_count = claim
            .party
            .map(|party| i32::try_from(party.recipients))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        let attendee_count = claim
            .party
            .map(|party| i32::try_from(party.attendees))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        let row = self
            .query_one(
                "INSERT INTO scheduling_claims(claim_id, kind, state, offering, \
                 operational_service, operational_location, operational_mode, supply_id, \
                 channel, displayed_start, displayed_end, occupied_start, occupied_end, units, \
                 duplicate_key, external_references, hold_expires_at, revision, policy_revision, actor, reason, \
                 owner_issuer, owner_subject, recipient_count, attendee_count, party_references, \
                 manager_source_issuer, manager_subject) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28) \
                 RETURNING created_at",
                &[
                    &claim.claim_id,
                    &kind,
                    &claim.state.as_str(),
                    &claim.offering,
                    &claim.operational_service,
                    &claim.operational_location,
                    &match claim.operational_mode {
                        registry_booking_core::BookingMode::ExactTime => "exact-time",
                        registry_booking_core::BookingMode::ArrivalWindow => "arrival-window",
                    },
                    &claim.supply_id,
                    &claim.channel,
                    &claim.displayed_start,
                    &claim.displayed_end,
                    &claim.occupied_start,
                    &claim.occupied_end,
                    &claim.units,
                    &claim.duplicate_key,
                    &serde_json::to_value(claim.external_references)
                        .map_err(|_| StoreError::Corrupt)?,
                    &claim.hold_expires_at,
                    &claim.revision,
                    &claim.policy_revision,
                    &claim.actor,
                    &claim.reason,
                    &claim.owner_issuer,
                    &claim.owner_subject,
                    &recipient_count,
                    &attendee_count,
                    &serde_json::to_value(claim.party_references)
                        .map_err(|_| StoreError::Corrupt)?,
                    &claim
                        .source_manager
                        .map(|manager| manager.source_issuer.as_str()),
                    &claim.source_manager.map(|manager| manager.subject.as_str()),
                ],
            )
            .await?;
        Ok(ClaimRow {
            claim_id: claim.claim_id,
            kind: claim.kind,
            state: claim.state,
            offering: claim.offering.to_owned(),
            supply_id: claim.supply_id.to_owned(),
            channel: claim.channel.map(str::to_owned),
            displayed_start: claim.displayed_start,
            displayed_end: claim.displayed_end,
            occupied_start: claim.occupied_start,
            occupied_end: claim.occupied_end,
            units: claim.units,
            allocations: Vec::new(),
            party: claim.party,
            party_references: claim.party_references.to_vec(),
            source_manager: claim.source_manager.cloned(),
            duplicate_key: claim.duplicate_key.map(str::to_owned),
            external_references: claim.external_references.to_vec(),
            hold_expires_at: claim.hold_expires_at,
            revision: claim.revision,
            policy_revision: claim.policy_revision,
            actor: claim.actor.to_owned(),
            reason: claim.reason.map(str::to_owned),
            created_at: row.get(0),
            closed_at: None,
            owner: Some(ClaimOwner {
                issuer: claim.owner_issuer.to_owned(),
                subject: claim.owner_subject.to_owned(),
            }),
        })
    }

    async fn insert_claim_allocations(
        &self,
        claim_id: Uuid,
        allocations: &[NewClaimAllocation<'_>],
    ) -> Result<(), StoreError> {
        let mut ordered = Vec::with_capacity(allocations.len());
        for allocation in allocations {
            let (kind, index) = if allocation.requirement == "primary" {
                ("primary", 0_i16)
            } else {
                let index = allocation
                    .requirement
                    .strip_prefix("additional:")
                    .and_then(|index| index.parse::<i16>().ok())
                    .ok_or(StoreError::Corrupt)?;
                ("additional", index)
            };
            ordered.push((kind, index, allocation));
        }
        ordered.sort_by(|left, right| {
            let left_requirement = (left.0 != "primary", left.1);
            let right_requirement = (right.0 != "primary", right.1);
            left_requirement
                .cmp(&right_requirement)
                .then_with(|| left.2.resource_id.cmp(right.2.resource_id))
        });
        let mut previous_requirement = None;
        let mut part_index = 0_i16;
        for (kind, index, allocation) in ordered {
            let requirement = (kind, index);
            if previous_requirement == Some(requirement) {
                part_index = part_index.checked_add(1).ok_or(StoreError::Corrupt)?;
            } else {
                previous_requirement = Some(requirement);
                part_index = 0;
            }
            self.execute(
                "INSERT INTO scheduling_claim_allocations( \
                 claim_id, requirement_kind, requirement_index, part_index, \
                 offering, operational_service, operational_location, \
                 operational_mode, anchor_id, resource_id, occupied_start, occupied_end, units) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,'exact-time',$8,$9,$10,$11,$12)",
                &[
                    &claim_id,
                    &kind,
                    &index,
                    &part_index,
                    &allocation.offering,
                    &allocation.operational_service,
                    &allocation.operational_location,
                    &allocation.anchor_id,
                    &allocation.resource_id,
                    &allocation.occupied_start,
                    &allocation.occupied_end,
                    &i32::try_from(allocation.units).map_err(|_| StoreError::Corrupt)?,
                ],
            )
            .await?;
        }
        Ok(())
    }

    async fn replace_claim_allocations(
        &self,
        claim_id: Uuid,
        allocations: &[NewClaimAllocation<'_>],
    ) -> Result<(), StoreError> {
        self.execute(
            "DELETE FROM scheduling_claim_allocations WHERE claim_id=$1",
            &[&claim_id],
        )
        .await?;
        self.insert_claim_allocations(claim_id, allocations).await
    }

    /// Close the claim under the revision its caller observed. The
    /// predicate, not an earlier read, decides: a concurrent lifecycle
    /// writer that already moved the claim makes this affect zero rows, and
    /// the caller rolls its whole transaction back behind the conflict.
    async fn close_claim(
        &self,
        claim_id: Uuid,
        state: ClaimState,
        reason: Option<&str>,
        observed_revision: i64,
    ) -> Result<bool, StoreError> {
        let closed = self
            .execute(
                "UPDATE scheduling_claims SET state=$2, reason=$3, \
                 revision=$4 + 1, closed_at=now(), changed_at=now() \
                 WHERE claim_id=$1 AND state='active' AND revision=$4",
                &[&claim_id, &state.as_str(), &reason, &observed_revision],
            )
            .await?;
        Ok(closed == 1)
    }

    async fn move_claim(
        &self,
        movement: &ClaimMove<'_>,
        observed_revision: i64,
    ) -> Result<bool, StoreError> {
        let recipient_count = movement
            .party
            .map(|party| i32::try_from(party.recipients))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        let attendee_count = movement
            .party
            .map(|party| i32::try_from(party.attendees))
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        let moved = self
            .execute(
                "UPDATE scheduling_claims SET supply_id=$2, displayed_start=$3, displayed_end=$4, \
                 occupied_start=$5, occupied_end=$6, channel=$7, units=$8, recipient_count=$9, \
                 attendee_count=$10, policy_revision=$11, revision=$12, changed_at=now() \
                 WHERE claim_id=$1 AND state='active' AND revision=$13",
                &[
                    &movement.claim_id,
                    &movement.supply_id,
                    &movement.displayed_start,
                    &movement.displayed_end,
                    &movement.occupied_start,
                    &movement.occupied_end,
                    &movement.channel,
                    &movement.units,
                    &recipient_count,
                    &attendee_count,
                    &movement.policy_revision,
                    &movement.next_revision,
                    &observed_revision,
                ],
            )
            .await?;
        Ok(moved == 1)
    }

    async fn insert_history(
        &self,
        claim_id: Uuid,
        revision: i64,
        kind: &str,
        occurred_at: DateTime<Utc>,
        actor: &str,
        detail: Value,
    ) -> Result<(), StoreError> {
        self.execute(
            "INSERT INTO scheduling_history(event_id, claim_id, revision, kind, occurred_at, \
             actor, detail) VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[
                &Uuid::new_v4(),
                &claim_id,
                &revision,
                &kind,
                &occurred_at,
                &actor,
                &detail,
            ],
        )
        .await?;
        Ok(())
    }

    async fn insert_outbox(
        &self,
        purpose: &str,
        claim_id: Uuid,
        appointment_revision: i64,
        due_at: DateTime<Utc>,
        payload: Value,
    ) -> Result<(), StoreError> {
        self.execute(
            "INSERT INTO scheduling_outbox(outbox_id, purpose, generation, state, attempt, \
             next_attempt_at, claim_id, appointment_revision, due_at, payload, event_product) \
             VALUES($1,$2,1,'pending',0,transaction_timestamp(),$3,$4,$5,$6,'booking')",
            &[
                &Uuid::new_v4(),
                &purpose,
                &claim_id,
                &appointment_revision,
                &due_at,
                &payload,
            ],
        )
        .await?;
        Ok(())
    }

    async fn cancel_unsent_reminders(&self, claim_id: Uuid) -> Result<(), StoreError> {
        // A reminder already attempted, or leased by a dispatcher right now,
        // is left alone: the dispatch core never cancels a job that may
        // have reached its destination, and the send-time liveness read
        // sets it aside instead.
        let schema = current_schema_in(&**self).await?;
        let table = JobTable::new(&schema, "scheduling_outbox", "outbox_id", "purpose")
            .map_err(|_| StoreError::Configuration)?;
        let rows = self
            .query(
                "SELECT outbox_id FROM scheduling_outbox \
                 WHERE claim_id=$1 AND purpose='reminder' AND state='pending' AND attempt=0",
                &[&claim_id],
            )
            .await?;
        for row in rows {
            let key =
                JobKey::new(row.get::<_, Uuid>(0), "reminder").map_err(|_| StoreError::Corrupt)?;
            cancel_unattempted(self, &table, &key)
                .await
                .map_err(|_| StoreError::IntentDispatch)?;
        }
        Ok(())
    }

    async fn insert_attempt(
        &self,
        attempt_id: Uuid,
        commitment: &Commitment<'_>,
        scope: &str,
        state: AttemptState,
        status_code: u16,
        receipt: Value,
    ) -> Result<(), CommitError> {
        let written = self
            .execute(
                "INSERT INTO scheduling_attempts(attempt_id, key_reference, actor_issuer, \
                 actor_subject, scope, idempotency_key, request_hash, state, status_code, receipt, \
                 expires_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING",
                &[
                    &attempt_id,
                    &commitment.key_reference(scope),
                    &commitment.actor_issuer,
                    &commitment.actor_subject,
                    &scope,
                    &commitment.idempotency_key,
                    &commitment.request_hash,
                    &state.as_str(),
                    &i32::from(status_code),
                    &receipt,
                    &commitment.attempt_expires_at,
                ],
            )
            .await?;
        if written == 0 {
            // The replay read at the head of this transaction saw no stored
            // attempt because the writer that owns the key had not committed
            // yet. Roll back this transaction's tentative effects; the
            // service then reconciles against the winning receipt.
            return Err(CommitError::KeyReused);
        }
        Ok(())
    }

    async fn claim_in_transaction(&self, claim_id: Uuid) -> Result<Option<ClaimRow>, StoreError> {
        // Serialize the ownership decision with owner erasure and lifecycle
        // writes, so a stale owner read cannot commit after the sweep.
        let row = self
            .query_opt(&format!("{SELECT_CLAIM} FOR UPDATE"), &[&claim_id])
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut claims = vec![map_claim_row(row)?];
        load_claim_allocations(self, &mut claims).await?;
        Ok(claims.pop())
    }

    async fn lock_duplicate_keys(
        &self,
        offerings: &[String],
        duplicate_key: &str,
    ) -> Result<(), StoreError> {
        self.execute(
            "WITH keys AS MATERIALIZED ( \
               SELECT DISTINCT hashtext(jsonb_build_array(current_schema(), offering, $2::text)::text) AS lock_key \
               FROM unnest($3::text[]) AS offering \
               ORDER BY lock_key \
             ) \
             SELECT pg_advisory_xact_lock($1, lock_key) FROM keys",
            &[&DUPLICATE_KEY_LOCK_NAMESPACE, &duplicate_key, &offerings],
        )
        .await?;
        Ok(())
    }

    async fn lock_caller_and_count_active_holds(
        &self,
        issuer: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        self.execute(
            "SELECT pg_advisory_xact_lock($1, \
             hashtext(jsonb_build_array(current_schema(), $2::text, $3::text)::text))",
            &[&HOLD_CEILING_LOCK_NAMESPACE, &issuer, &subject],
        )
        .await?;
        let row = self
            .query_one(
                "SELECT count(*) FROM scheduling_claims \
                 WHERE owner_issuer=$1 AND owner_subject=$2 \
                   AND kind='hold' AND state='active' AND hold_expires_at > $3",
                &[&issuer, &subject, &now],
            )
            .await?;
        Ok(row.get(0))
    }
}

fn validated_undelivered_intents_limit(limit: i64) -> Result<i64, StoreError> {
    if (1..=MAXIMUM_UNDELIVERED_INTENTS_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err(StoreError::InvalidUndeliveredIntentsLimit)
    }
}

fn tls_connector(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, StoreError> {
    registry_platform_crypto::tls::install_default_provider()
        .map_err(|_| StoreError::Configuration)?;
    if let Some(reference) = &config.ca_bundle_ref {
        let certificate = secrets
            .resolve_public_document(reference)
            .map_err(|error| {
                StoreError::SecretConfiguration(describe_secret_failure(
                    "database.caBundleRef",
                    reference,
                    &error,
                ))
            })?;
        let roots = registry_platform_postgres::pem_root_store(certificate.expose_secret())
            .map_err(|_| StoreError::Configuration)?;
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| StoreError::Configuration)
    }
}

#[cfg(test)]
mod query_bound_tests {
    use super::*;

    #[test]
    fn undelivered_intents_limit_is_positive_and_bounded() {
        assert_eq!(validated_undelivered_intents_limit(1).unwrap(), 1);
        assert_eq!(
            validated_undelivered_intents_limit(MAXIMUM_UNDELIVERED_INTENTS_LIMIT).unwrap(),
            MAXIMUM_UNDELIVERED_INTENTS_LIMIT
        );
        for limit in [0, -1, MAXIMUM_UNDELIVERED_INTENTS_LIMIT + 1, i64::MAX] {
            assert!(matches!(
                validated_undelivered_intents_limit(limit),
                Err(StoreError::InvalidUndeliveredIntentsLimit)
            ));
        }
    }
}

#[cfg(test)]
mod retained_policy_tests {
    use super::*;
    use registry_booking_core::AUTHORED_POLICY_FILE;

    const EXAMPLE: &str =
        include_str!("../../../products/booking/examples/standalone-exact-time/booking.yaml");

    fn current_document() -> Value {
        let policy = BookingPolicy::read(AUTHORED_POLICY_FILE, EXAMPLE.as_bytes())
            .expect("the example policy")
            .value;
        serde_json::to_value(policy).expect("serialize the example policy")
    }

    /// Rewrite one id-keyed collection the way an earlier release stored it:
    /// a list whose entries carry their own `id`.
    fn listed(document: &mut Value, collection: &str) {
        let entries = match document.get(collection) {
            Some(Value::Object(entries)) => entries
                .iter()
                .map(|(id, entry)| {
                    let mut entry = entry.clone();
                    entry
                        .as_object_mut()
                        .expect("an id-keyed entry is an object")
                        .insert("id".to_owned(), json!(id));
                    entry
                })
                .collect(),
            _ => vec![json!({"id": "observer"})],
        };
        document
            .as_object_mut()
            .expect("a policy document is an object")
            .insert(collection.to_owned(), Value::Array(entries));
    }

    #[test]
    fn predecessor_history_accepts_only_the_matching_envelope_and_keeps_the_digest() {
        let current = retained_policy(current_document()).unwrap();
        let mut previous = current_document();
        previous["kind"] = json!("SchedulingProject");
        assert!(retained_policy(previous.clone()).is_err());
        previous["apiVersion"] = json!("id.registrystack.org/formats/scheduling/project/v1alpha1");
        let stored = retained_policy(previous.clone()).unwrap();
        assert_eq!(stored, current);
        let historical = json!({"schema": previous["apiVersion"], "policy": previous});
        let bytes = registry_platform_canonical_json::canonicalize_json(&historical).unwrap();
        assert_eq!(
            registry_platform_config::sha256_uri(&bytes),
            current.policy_digest()
        );
        previous["unknownMember"] = json!("unreadable");
        assert!(retained_policy(previous).is_err());
    }

    #[test]
    fn a_current_policy_document_reads_back() {
        retained_policy(current_document()).expect("the current shape reads");
    }

    #[test]
    fn a_policy_stored_in_the_list_form_names_the_collection_and_a_new_database() {
        for (collection, expected) in [
            ("services", "services[*].id"),
            ("offerings", "offerings[*].id"),
            ("holidaySets", "holidaySets[*].id"),
            ("openings", "openings[*].id"),
            ("hooks", "hooks[*].id"),
        ] {
            let mut document = current_document();
            listed(&mut document, collection);
            let refusal = retained_policy(document).expect_err(collection);
            assert!(
                matches!(refusal, StoreError::StoredByEarlierRelease { member } if member == expected),
                "{collection}: {refusal:?}"
            );
            let text = refusal.to_string();
            assert!(
                text.contains("stored by an earlier release")
                    && text.contains(&format!("`{expected}`"))
                    && text.contains("start Booking from a new database"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_list_form_holiday_set_with_the_removed_member_names_that_member() {
        let mut document = current_document();
        listed(&mut document, "holidaySets");
        document["holidaySets"][0]["because"] = json!("Office closures");
        let refusal = retained_policy(document).expect_err("an earlier-release member");
        assert!(
            matches!(
                refusal,
                StoreError::StoredByEarlierRelease {
                    member: "holidaySets[*].because"
                }
            ),
            "{refusal:?}"
        );
    }

    #[test]
    fn a_damaged_current_document_stays_corrupt() {
        let mut document = current_document();
        document["services"] = json!("not a collection");
        assert!(matches!(
            retained_policy(document),
            Err(StoreError::Corrupt)
        ));
    }
}

/// Connections a migration-credential pool opens. Migration, activation, and
/// operator imports run one transaction at a time, so the pool stays small.
const MIGRATION_POOL_MAX_SIZE: usize = 2;

/// How a pool's connections are sized and bounded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PoolRole {
    /// A request pool: bounded PostgreSQL session timeouts apply.
    Runtime { maximum_connections: usize },
    /// Migration, activation, and operator imports: socket bounds only, so a
    /// long schema or import statement is never cut short by a session
    /// timeout.
    Migration,
}

impl PoolRole {
    fn maximum_connections(self) -> usize {
        match self {
            Self::Runtime {
                maximum_connections,
            } => maximum_connections,
            Self::Migration => MIGRATION_POOL_MAX_SIZE,
        }
    }

    fn bound_sessions(self, postgres: &mut PgConfig) {
        if let Self::Runtime { .. } = self {
            registry_platform_postgres::set_runtime_session_defaults(postgres);
        }
    }
}

/// The driver configuration the pool is built from, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
fn driver_config(
    config: &DatabaseConfig,
    url: &str,
    witness: Option<&DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    resolve: &registry_platform_config::HostResolver,
) -> Result<(PgConfig, bool), StoreError> {
    let postgres = registry_platform_postgres::parse_runtime_url(url, config, witness)
        .map_err(|error| error.at_url(member))?;
    if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
        return Err(StoreError::Configuration);
    }
    let (transport, mut postgres) =
        registry_platform_postgres::postgres_connection(config, postgres, witness, resolve)?;
    let verified_tls = transport == DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    Ok((postgres, verified_tls))
}

#[cfg(test)]
mod driver_config_tests {
    use registry_platform_config::Gated;

    use super::*;

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config = registry_platform_config::DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
        let (postgres, tls) = driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name for certificate verification"),
        )
        .unwrap();
        assert!(tls);
        assert_eq!(
            postgres.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
    }

    #[test]
    fn a_loopback_name_reaches_the_pool_as_numeric_loopback_addresses() {
        // A fixed answer, so the test needs no particular `localhost` mapping
        // on the machine that runs it.
        let fixed = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ])
        };
        let config = DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let (postgres, verified_tls) = driver_config(
            &config,
            "postgresql://app@localhost:5433/booking",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &fixed,
        )
        .unwrap();
        assert!(!verified_tls);
        assert!(postgres.get_hosts().is_empty());
        assert_eq!(
            postgres.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ]
        );
        assert!(postgres.get_ports().iter().all(|port| *port == 5433));
    }

    #[test]
    fn socket_defaults_are_applied_and_explicit_keepalive_settings_are_preserved() {
        let config = registry_platform_config::DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
        let (defaulted, _) = driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name"),
        )
        .unwrap();
        assert_eq!(defaulted.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            defaulted.get_keepalives_interval(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(defaulted.get_keepalives_retries(), Some(3));
        assert_eq!(
            defaulted.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );

        let (explicit, _) = driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full&keepalives_idle=45&keepalives_interval=10&keepalives_retries=4",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name"),
        )
        .unwrap();
        assert_eq!(explicit.get_keepalives_idle(), Duration::from_secs(45));
        assert_eq!(
            explicit.get_keepalives_interval(),
            Some(Duration::from_secs(10))
        );
        assert_eq!(explicit.get_keepalives_retries(), Some(4));
        assert_eq!(
            explicit.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
    }

    #[test]
    fn runtime_pools_default_to_ten_connections_and_honour_the_configured_size() {
        let runtime = |pool: Option<&DatabasePoolConfig>| PoolRole::Runtime {
            maximum_connections: DatabasePoolConfig::effective_maximum_connections(pool),
        };
        assert_eq!(runtime(None).maximum_connections(), 10);
        let configured = DatabasePoolConfig {
            maximum_connections: 24,
        };
        assert_eq!(runtime(Some(&configured)).maximum_connections(), 24);
        assert_eq!(PoolRole::Migration.maximum_connections(), 2);
    }

    #[test]
    fn only_runtime_pools_carry_session_timeouts() {
        let mut runtime = PgConfig::new();
        PoolRole::Runtime {
            maximum_connections: 10,
        }
        .bound_sessions(&mut runtime);
        let options = runtime.get_options().unwrap_or_default();
        assert!(options.contains("-c statement_timeout="), "{options}");
        assert!(
            options.contains("-c idle_in_transaction_session_timeout="),
            "{options}"
        );

        let mut migration = PgConfig::new();
        PoolRole::Migration.bound_sessions(&mut migration);
        assert_eq!(migration.get_options(), None);
    }
}

#[cfg(test)]
mod store_helper_tests {
    use super::*;

    fn sample_member(resource_id: &str) -> PoolMember {
        PoolMember {
            resource_id: resource_id.to_owned(),
            capabilities: Vec::new(),
            available: true,
            capacity_units: 1,
            availability: None,
        }
    }

    #[test]
    fn group_pool_members_preserves_pool_and_member_order_with_empty_pools() {
        let pools = group_pool_members(
            vec![
                "pool-a".to_owned(),
                "pool-empty".to_owned(),
                "pool-b".to_owned(),
            ],
            vec![
                ("pool-a".to_owned(), sample_member("r-1")),
                ("pool-a".to_owned(), sample_member("r-2")),
                ("pool-b".to_owned(), sample_member("r-3")),
                ("orphan".to_owned(), sample_member("r-ignored")),
            ],
        );
        assert_eq!(pools.len(), 3);
        assert_eq!(pools[0].id, "pool-a");
        assert_eq!(
            pools[0]
                .members
                .iter()
                .map(|member| member.resource_id.as_str())
                .collect::<Vec<_>>(),
            vec!["r-1", "r-2"]
        );
        assert_eq!(pools[1].id, "pool-empty");
        assert!(pools[1].members.is_empty());
        assert_eq!(pools[2].id, "pool-b");
        assert_eq!(
            pools[2]
                .members
                .iter()
                .map(|member| member.resource_id.as_str())
                .collect::<Vec<_>>(),
            vec!["r-3"]
        );
    }

    #[test]
    fn snapshots_by_supply_groups_claims_by_window_preserving_order() {
        let now = Utc::now();
        let make_claim = |id: &str, supply_id: &str, units: u32| LedgerClaim {
            id: id.to_owned(),
            offering: "arrival".to_owned(),
            supply_id: supply_id.to_owned(),
            kind: LedgerKind::Booking,
            channel: None,
            start: now,
            end: now + TimeDelta::minutes(30),
            units,
            duplicate_key: None,
            expires_at: None,
        };
        let grouped = snapshots_by_supply(vec![
            make_claim("c-1", "w-1", 2),
            make_claim("c-2", "w-1", 1),
            make_claim("c-3", "w-2", 4),
        ]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(
            grouped["w-1"]
                .claims
                .iter()
                .map(|claim| claim.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c-1", "c-2"]
        );
        assert_eq!(
            grouped["w-2"]
                .claims
                .iter()
                .map(|claim| claim.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c-3"]
        );
        assert!(snapshots_by_supply(Vec::new()).is_empty());
    }
}
