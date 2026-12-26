// SPDX-License-Identifier: Apache-2.0
//! Embedded Registry Flow worker. All decisions are made by the checked
//! project. Only Duroxide delivers activities, timers and buffered signals.

mod db;
mod engine;
mod model;
mod owner;
mod service;
mod worker;

pub use db::Database;
pub use engine::Engine;
pub use model::*;
pub use owner::*;
pub use service::Flow;

pub const ENGINE_VERSION: &str = "duroxide-0.2.1/pg-0.2.0";
pub const INTERPRETER_VERSION: &str = "1.0.0";
