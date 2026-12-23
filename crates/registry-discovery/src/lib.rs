// SPDX-License-Identifier: Apache-2.0
//! Closed immutable index and read-only Registry Discovery service.

/// The canonical index inside every Discovery package.
pub const INDEX_FILE: &str = "discovery-index.json";
/// The command that creates a Discovery package, named in package refusals.
pub const PACKAGE_COMMAND: &str = "discoveryctl package";
/// The index plus the optional shared `REVISION` envelope file.
pub const MAXIMUM_PACKAGE_FILES: usize = 2;
/// The index plus a maximum-length shared `REVISION` line.
pub const MAXIMUM_PACKAGE_BYTES: u64 = MAXIMUM_INDEX_BYTES + 257;
/// Discovery package files live directly under the package root.
pub const MAXIMUM_PACKAGE_DEPTH: usize = 1;

/// Build identity for the independently versioned Discovery product.
pub mod build_info {
    include!(concat!(env!("OUT_DIR"), "/product_build_info.rs"));
}

#[cfg(feature = "server")]
pub mod cli;
mod dcat;
pub mod model;
pub mod openapi;
#[cfg(feature = "runtime-config")]
mod package;
#[cfg(feature = "server")]
pub mod problem;
pub mod query;
#[cfg(feature = "runtime-config")]
pub mod runtime_config;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod startup;

pub use dcat::{verify_full_directory_export_bounds, ExportBoundError};
pub use model::*;
#[cfg(feature = "runtime-config")]
pub use package::{load_index, load_verified_index, package_limits, StartupError};
pub use query::{
    parse_service_filters, CatalogItem, CatalogResponse, Directory, OperationsResponse,
    ParticipantRecord, ParticipantsResponse, QueryError,
};
#[cfg(feature = "runtime-config")]
pub use runtime_config::{
    check_runtime, check_runtime_with_package, LogLevel, RuntimeCheck, RuntimeConfig,
    RuntimeLimits, RuntimeListener, RUNTIME_API_VERSION, RUNTIME_KIND,
};
#[cfg(feature = "server")]
pub use server::{router, DiscoveryService, ServiceConfigError};
#[cfg(feature = "server")]
pub use startup::{
    load_runtime, prepare, serve, serve_from_path_until, PreparedDiscovery,
    MAXIMUM_LISTENER_BIND_CHARACTERS,
};
