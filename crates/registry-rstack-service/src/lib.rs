// SPDX-License-Identifier: Apache-2.0
//! Tool-side API for the shared service compiler.

pub mod installation;
pub mod prepare;

pub use registry_platform_config::service_authoring::{
    inspect_review, review_tool_failure, run_review_tool, ReviewToolFailure, ReviewToolOutput,
};
pub use registry_platform_config::service_compiler::*;
pub use registry_platform_config::service_projects::{
    check_projects, OwnerReports, ProjectChecks, ReviewInspection,
};
