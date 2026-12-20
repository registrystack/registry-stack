// SPDX-License-Identifier: Apache-2.0

//! The EIP processors, one submodule per ported Enterprise Integration
//! Pattern from the Camel port table
//! (products/adapter/scripts/camel-port-table.yaml).
//!
//! Message transformation: `set_body`, `transform`, `set_header`,
//! `set_property`, `remove_header`, `remove_property`, `script`.
//! Routing: `to`, `choice`, `filter`, `stop`, `validate`,
//! `throw_exception`. Splitting and aggregation: `loop`, `split`,
//! `enrich`, and the `aggregation` strategies. Resilience:
//! `circuit_breaker` and `throttle`. Error structure: `do_try`. The
//! `idempotentConsumer` EIP holds the write custody seam's key bound
//! (`engine::exchange`).
//!
//! Camel defaults hold unless the port table says otherwise. Pagination
//! is not an EIP and gets none: the facade side is the continuation
//! contract.

pub mod aggregation;
pub mod choice;
pub mod circuit_breaker;
pub mod convert;
pub mod do_try;
pub mod enrich;
pub mod filter;
pub(crate) mod handoff;
pub mod idempotent_consumer;
pub mod r#loop;
#[cfg(any(feature = "job-file", feature = "job-rabbitmq"))]
pub(crate) mod poll_enrich;
pub mod redelivery;
pub mod remove_header;
pub mod remove_property;
pub mod script;
pub mod set_body;
pub mod set_header;
pub mod set_property;
pub mod split;
pub mod stop;
pub mod throttle;
pub mod throw_exception;
pub mod to;
pub mod transform;
pub mod validate;
pub mod validate_schema;
