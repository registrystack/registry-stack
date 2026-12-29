// SPDX-License-Identifier: Apache-2.0

//! Registry Notifications runtime: the operator configuration, bearer
//! authentication against authored access profiles, the HTTP surface, and
//! the PostgreSQL store.

pub mod activation;
pub mod audit;
pub mod auth;
pub mod callbacks;
pub mod config;
pub mod dispatch;
pub mod http;
pub mod http_provider;
pub mod limits;
pub mod messages;
pub mod metrics;
pub mod package;
pub mod park;
pub mod providers;
pub mod receipts;
pub mod retention;
pub mod runtime;
#[cfg(feature = "schema")]
pub mod schema;
pub mod smtp;
pub mod store;
