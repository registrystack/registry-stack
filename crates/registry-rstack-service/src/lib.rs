// SPDX-License-Identifier: Apache-2.0
//! Tool-side API for the shared service compiler.

pub use registry_platform_config::service_authoring::{
    check_action_contracts, inspect_review, review_tool_failure, run_review_tool, NamedProject,
    ReviewToolFailure, ReviewToolOutput,
};
pub use registry_platform_config::service_compiler::*;
