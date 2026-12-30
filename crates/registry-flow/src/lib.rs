// SPDX-License-Identifier: Apache-2.0
//! Embedded Registry Flow worker. All decisions are made by the checked
//! project. Only Duroxide delivers activities, timers and buffered signals.

mod admission;
pub use admission::{DocumentStart, Predecessor, VerifiedCaller, VerifiedEvent, VerifiedPerson};
mod db;
mod engine;
pub mod http;
mod late;
mod model;
mod owner;
mod ownership;
mod retention;
pub mod schedule;
mod service;
mod worker;

pub use db::{upgrade::BlockedRun, Database, Inventory, Migration};
pub use engine::{Engine, Sweep};
pub use http::{verify_event, Api, CallContext, HookField, HookSource, HookSubject, Machine};
pub use model::*;
pub use owner::*;
pub use service::Flow;

pub const ENGINE_VERSION: &str = "duroxide-0.2.1/pg-0.2.0";
pub const INTERPRETER_VERSION: &str = "1.0.0";
pub const INTERPRETER_VERSION_V2: &str = "2.0.0";
mod installed;
pub use installed::{Deployment, ExclusiveTarget, InstalledPlan, Standalone};
pub mod cli;
pub mod client;
pub mod runtime;
#[cfg(feature = "schema")]
pub mod schema;

#[cfg(all(test, feature = "postgres-test"))]
extern crate self as registry_flow;
#[cfg(all(test, feature = "postgres-test"))]
mod occurrence_tests;
#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/mod.rs"]
mod test_support;
