//! Credential status ledger for status-required requirements.
//!
//! This module is mechanism only. It applies the fixed transition table, keys
//! every selector value and holder key thumbprint before anything is written,
//! and decides nothing about eligibility or policy. It never logs or returns a
//! selector value, a record identifier, a raw holder key thumbprint, or an
//! extract metadata value.
//!
//! Every ledger write runs in a transaction pinned at READ COMMITTED, whatever
//! the server, role or database default isolation level is.

mod apply;
mod database;
mod error;
mod inheritance;
mod issuance;
mod key_versions;
mod keys;
mod ledger;
mod observations;
mod operator;
mod pending;
mod pools;
mod provenance;
mod pseudonym;
mod publish;
mod publisher;
mod reconciliation;
mod retention;
mod schema;
mod transition;

pub use apply::MappingRegistration;
pub use database::CredentialStatus;
pub use error::{SqlState, StatusError};

pub use inheritance::{inherited_status, ObservedStatus, SourceRead};
pub use issuance::{
    AllocationFields, CredentialMembers, IssuanceTransaction, IDLE_IN_TRANSACTION_MARGIN,
};
pub use keys::{
    validate_key_separation, HolderDigestKeyRing, KeyError, KeyRing, KeyRole, KeySeparationError,
    KeyVersion, PseudonymKeyRing, StatusKey, MINIMUM_STATUS_KEY_BYTES,
};
pub use ledger::{
    LedgerConfig, ListPolicy, StatusEntry, StatusLedger, StatusListId, StatusReference,
    STATUS_LIST_BITS, STATUS_LIST_ENTRY_COUNT,
};
pub use observations::{Observation, ObservationOutcome, SourceObservationTime};
pub use operator::{
    CaseReference, OperatorAction, OperatorActor, OperatorChange, OperatorError, OperatorReport,
    OperatorRequestAnswer, OperatorRequestKey, PendingItem, PendingReport, StatusTarget,
    OPERATOR_REFERENCE_GRAMMAR_MESSAGE,
};
pub use pending::PendingReinstatement;
pub use pools::{
    IssuancePool, ReservedPool, DEFAULT_ISSUANCE_POOL_SIZE, DEFAULT_RESERVED_POOL_SIZE,
};
pub use provenance::{
    MappingVersion, Provenance, ProvenanceText, ReasonCategory, SourceRevision, SourceTime,
    TransitionOutcome, TransitionRequest,
};
pub use pseudonym::{
    HolderKeyDigest, HolderKeyThumbprint, PseudonymError, StatusPseudonym, StatusSubject,
};
pub use publish::{encode_status_list, ListSnapshot};
#[cfg(test)]
pub(crate) use publisher::PublishOutcome;
pub use publisher::{
    PublicationReport, PublicationSettings, ServedList, StatusListClaim, StatusListClaims,
    StatusListPublisher,
};
pub use reconciliation::{newer_than, KeyedEntry, ObservedRevision, ReconciliationView};
pub use retention::{
    check_observation_retention, retention_floor, RetentionBelowFloor, OPERATOR_REQUEST_RETENTION,
    PURGE_BATCH_ROWS,
};
pub use schema::{SchemaName, DEFAULT_SCHEMA};
pub use transition::{transition, EntryStatus, Refusal, Transition, TransitionCause};

use std::time::Duration;

/// Default clock-skew allowance between Evidence and its sources.
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(10 * 60);

/// Default deadline across every member of one signing transaction.
pub const DEFAULT_SIGNING_TRANSACTION_DEADLINE: Duration = Duration::from_secs(20);
