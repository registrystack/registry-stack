// SPDX-License-Identifier: Apache-2.0
//! Tool-side API for the shared service compiler.

pub mod installation;

pub use registry_platform_config::service_authoring::{
    inspect_review, inspect_review_for, review_tool_failure, run_review_tool, ReviewToolFailure,
    ReviewToolOutput, ReviewUse,
};
pub use registry_platform_config::service_compiler::*;
pub use registry_platform_config::service_projects::{
    check_projects, OwnerReports, ProjectChecks, ReviewInspection,
};
