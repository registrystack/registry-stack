// SPDX-License-Identifier: Apache-2.0
//! Bounded server-side Coordinator admissions, progress, office handovers and recovery.
//!
//! Reads, office actions and recovery calls each send once. After an uncertain
//! control response, inspect the run before deciding what to do next.
//! `start` resends an admission whose outcome
//! is unknown under the caller's same key and body, at most
//! `CoordinatorClientConfig::with_maximum_mutation_retries` times. The caller
//! chooses the key and, after an error whose outcome is unknown, must retain
//! the same verified issuer, subject, client, workflow, input and key to recover.
//! A service-owned run never becomes citizen-owned because its input names a
//! citizen's record. Authorize the source record independently before
//! disclosing an application-level correlation.
//! Reconciliation observes the original supported product receipt without
//! retrying or replacing the command. Office actions require their own
//! authorization. A late decision can start a linked run while the original
//! stays closed. Use `coordinatorctl` for doctor, holds, execution recovery and
//! retention.
//! `retry_same_if` binds acceptance to the exact inspected step and positive
//! generation supplied by the caller. `retry_same` remains available for
//! callers that do not supply that freshness check. Inspection preserves the
//! optional caller-specific `recovery.retry_authorized` value, while absence
//! remains compatible with an older Coordinator.
//!
//! Every Coordinator refusal is an RFC 9457 `application/problem+json`
//! document with required `type`, `title`, `status`, `detail`, `code` and
//! `traceId` members, an optional `pointer`, and in development an optional
//! `failedCheck`. The client accepts one as
//! `CoordinatorClientError::Problem` only
//! when its status equals the answer's, its `traceId` equals the answer's
//! `traceparent` trace, and its `type` is its `family.reason` code under
//! `https://id.registrystack.org/problems/registry-coordinator/`; anything else
//! is a protocol failure. The client discards the title, detail, pointer and failed check. Redirects
//! and ambient proxies are disabled by the shared transport, and
//! JSON/header/body bounds are enforced on every response.

#![deny(unsafe_code)]

mod client;
mod config;
mod error;
mod model;

pub use chrono::{DateTime, Utc};
pub use client::{CoordinatorClient, CoordinatorComplete};
pub use config::CoordinatorClientConfig;
pub use error::{CoordinatorClientError, CoordinatorProtocolFailure};
pub use model::{
    CaseReference, Checked, CoordinatorReason, CoordinatorReasonCode, CountScope, EffectKind,
    EffectState, EffectStatus, ExpectedCancel, ExpectedRetry, FollowUpStatus, HistoryEntry,
    HoldDetail, KeyRequirement, LastObservation, OfficeWorkCount, OperationIdentity, ProposalTurn,
    RanOut, RanOutCounts, RanOutStep, ReceiptCheck, ReceiptCheckResult, RecoveryAction,
    RecoverySemantics, RecoveryStatus, ReminderState, ReminderStatus, ResolvedBy, RetryBlockReason,
    RetryScheduled, RunCountQuery, RunCounts, RunGroup, RunHistory, RunInspection, RunList,
    RunListOrder, RunListQuery, RunListState, RunStatus, SearchedReference, StartRunRequest,
    StepStatus, WaitStatus, WaitingCount, WorkResolution, WorkflowContract,
};
pub use registry_platform_audit::operator_reason::{
    reason_code, InvalidOperatorReference, MissingOperatorReference, OperatorReason,
    OperatorReference, ReasonCode, MAXIMUM_OPERATOR_REFERENCE_CHARS, OPERATOR_REFERENCE_PATTERN,
};
pub use registry_platform_httputil::client::{BearerToken, TransportKind};
pub use registry_platform_httputil::PeerPolicy;
pub use uuid::Uuid;
