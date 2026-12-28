// SPDX-License-Identifier: Apache-2.0

//! The governed-ingestion job host: the item table, the pass, the
//! interval trigger, and the destination seam.
//!
//! The host owns identity and progress, never payloads. One row per item
//! carries the item's key, a plain `sha256:` digest of its projection, a
//! change sequence, and the destination's answer; the job state row
//! carries the opaque source position and the pass schedule. The pass is
//! the only unit of work: one bounded page read, the per-item comparison,
//! the hand-offs through the [`destination::JobDestination`] seam, and
//! the saved position. A trigger decides only when a pass starts.
//!
//! Direct delivery maps the declared projection to one BReg operation.
//! The retry identity is derived from the job id, item key, sequence
//! and digest. The destination never sees the raw source item.

pub mod destination;
#[cfg(feature = "direct-breg")]
pub mod direct_breg;
#[cfg(feature = "job-hook")]
pub mod hook_ingress;
pub mod metrics;
pub mod pass;
#[cfg(feature = "job-postgres")]
pub mod postgres_source;
pub mod projection;
#[cfg(feature = "job-rabbitmq")]
pub mod rabbitmq_source;
pub mod runtime_destination;
pub mod serve;
#[cfg(feature = "job-sftp")]
pub mod sftp_source;
pub mod store;
#[cfg(feature = "job-rabbitmq")]
pub mod tls_provider;
pub mod trigger;

pub mod cli;
