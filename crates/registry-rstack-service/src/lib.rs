// SPDX-License-Identifier: Apache-2.0
//! Tool-side API for the shared service compiler.

pub use registry_platform_config::service_compiler::*;

mod review;
pub use review::{inspect_review, run_review_tool};
