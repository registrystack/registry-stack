// SPDX-License-Identifier: Apache-2.0
//! One installation reader for offline checks, startup and active connection checks.
use super::{Installation, ENVELOPE};
use registry_platform_config as cfg;
use registry_platform_yaml::{ExternalId, RetiredApiVersion};
use serde::{Deserialize, Deserializer};
use std::path::Path;

pub(crate) fn loader(
    posture: registry_platform_posture::DeclaredPosture,
) -> cfg::RuntimeConfigLoader {
    cfg::RuntimeConfigLoader::new(ENVELOPE, posture)
        .require_trusted_ownership()
        .removed_keys(&[cfg::RemovedKey {
            path: "capabilityVersion",
            replacement: "Remove the capabilityVersion line.",
        }])
        .retired_api_versions(&[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/flow/installation/v1alpha1",
            replacement: "Write a v1alpha2 FlowInstallation with variants for each operation.",
        }])
}

impl Installation {
    /// Check the installed format without reading a package or secrets.
    pub fn check_offline(
        path: &Path,
        posture: registry_platform_posture::DeclaredPosture,
        environment: bool,
    ) -> cfg::RuntimeFileCheck<Self> {
        super::check::inspect(path, posture, environment).0
    }
}

// A registry field keeps its exact spelling. An explicit null is invalid.
pub(super) fn predecessor_field<'de, D>(de: D) -> Result<Option<ExternalId>, D::Error>
where
    D: Deserializer<'de>,
{
    ExternalId::deserialize(de).map(Some)
}
