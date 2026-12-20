// SPDX-License-Identifier: Apache-2.0

//! Author a transformation once and run it over a complete in-memory
//! snapshot. The caller owns acquisition, permissions and release.

mod budget;
mod exact;
mod joins;
pub mod mapping;
#[cfg(feature = "runtime")]
mod plan;
#[cfg(feature = "validation")]
pub mod public_schema;
mod schema_keywords;
mod tables;
#[cfg(feature = "runtime")]
pub use plan::{TransformPlan, SCRIPT_PROFILE};

pub use budget::*;
pub use exact::{integers_fit_engine, parse_exact_json, parse_exact_schema_json, ExactJsonError};
pub use joins::{Cardinality, Coverage, Join, JoinKey, JoinKind};
pub use mapping::*;
pub use tables::*;

/// apiVersion of the authored mapping model.
pub const ADAPTER_MAPPING_API_VERSION: &str =
    "id.registrystack.org/formats/adapter/mapping/v1alpha1";

/// Kind of the authored mapping model.
pub const ADAPTER_MAPPING_KIND: &str = "AdapterMapping";

/// The single authored envelope for offline, Adapter and Evidence hosts.
pub const ADAPTER_MAPPING_FORMAT: registry_platform_yaml::FormatSpec<'static> =
    registry_platform_yaml::FormatSpec {
        kind: ADAPTER_MAPPING_KIND,
        envelope: registry_platform_yaml::EnvelopeRule::ApiVersionKind {
            api_versions: &[registry_platform_yaml::ApiVersion::current(
                ADAPTER_MAPPING_API_VERSION,
            )],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
