//! Registry Casework runtime.

// The unit tests share the PostgreSQL fixture of the integration tests, which names this crate.
#[cfg(all(test, feature = "postgres-test"))]
extern crate self as registry_casework;

mod activation;
mod assignment;
mod audit;
mod auth;
mod clocks;
mod config;
mod document_store;
mod hooks;
mod http;
mod metrics;
mod open_work;
pub mod problem;
mod review;
mod runtime;
#[cfg(feature = "schema")]
pub mod schema;
mod service;
mod store;
mod task_grants;

pub use activation::*;
#[cfg(any(test, feature = "postgres-test"))]
pub use audit::AuditCapture;
pub use audit::{CaseworkAudit, CASEWORK_AUDIT_SCHEMA};
pub use auth::*;
pub use config::*;
pub use document_store::{DocumentStore, DocumentStoreConfig, DocumentStoreError, OpenedFile};
pub use hooks::{
    BlockedDeliveries, TaskHookActivationError, TaskHookDelivery, TaskHookIdentity, TaskHooks,
};
pub use http::*;
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub use metrics::scrape_for_test;
pub use open_work::*;
pub use review::*;
pub use runtime::*;
pub use service::*;
pub use store::*;
