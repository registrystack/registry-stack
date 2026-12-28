// SPDX-License-Identifier: Apache-2.0
//! Durable institutional coordination using shared Registry Platform primitives.

mod action_check;
pub mod adapters;
pub mod authoring;
mod brake;
pub mod breg_action;
mod breg_proposal;
pub mod calendar_trigger;
pub mod case_reference;
#[cfg(test)]
mod check_matches_startup_tests;
pub mod compare;
pub mod completion;
pub mod contracts;
pub mod decision;
pub mod definition;
pub mod error;
pub mod event_trigger;
pub mod evidence;
pub mod external_http;
mod follow_check;
mod functions;
mod kept;
mod lanes;
mod mapping_check;
pub mod operations;
mod outbound;
mod own_work;
pub mod problem;
pub mod project;
mod project_check;
mod project_read;
pub mod protocol;
mod provision;
mod read_in_force;
pub mod reason;
mod record_read;
mod review;
pub mod runtime;
#[cfg(feature = "schema")]
pub(crate) mod schema;
mod stop_log;
pub mod store;
pub mod worker;

pub use error::{CoordinatorError, Result};

pub mod access;
pub mod deployment;
pub mod http;
pub mod metrics;
pub mod protected_state;
pub mod scenarios;

pub mod cli;
pub mod sdk;
pub mod service;
