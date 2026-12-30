// SPDX-License-Identifier: Apache-2.0

//! The Base Registry Engine binding of the MCP gateway: the citizen's tools,
//! the per-call delegation, and the settings one binding declares. The
//! `registry-mcp` program serves it.

#[cfg(not(unix))]
compile_error!("registry-breg-mcp requires a Unix target for owner-only secret file guarantees");

mod client;
pub mod config;
mod contract;
mod gateway;
mod handler;
mod idempotency;
#[cfg(test)]
#[path = "../tests/support/mock_registry.rs"]
mod mock_registry;
mod problems;
mod provider;
mod tools;

pub use provider::{breg_binding, BRegBindingError, BREG_TOOL_NAMES};
