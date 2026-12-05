// SPDX-License-Identifier: Apache-2.0

//! The generated Session function table and the runtime facts used to build it.

use std::collections::BTreeMap;

use registry_platform_yaml::{
    ApiVersion, BoundedU32, Digest, EnvelopeRule, ExternalId, FormatSpec, LocalId, UniqueList,
};
use serde::{Deserialize, Serialize};

use crate::{SecretProvidersConfig, SecretReference};

pub const SESSION_RUNTIME_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "PlatformSessionRuntimeConfig",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

pub const FUNCTIONS_PREFIX: &str = "/api/functions/";
pub const MACHINE_FUNCTIONS_PREFIX: &str = "/api/machine/functions/";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionFunctionsBlock {
    pub service_id: LocalId,
    pub declaration_digest: Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_audience: Option<String>,
    pub passes: PassCaps,
    pub service_calls_per_person: ServiceCallsPerPerson,
    pub service_identities: Vec<ServiceIdentity>,
    pub entries: BTreeMap<LocalId, SessionFunction>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PassCaps {
    pub per_session: BoundedU32<1, 64>,
    pub per_function: BoundedU32<1, 1_000_000>,
    pub total: BoundedU32<1, 1_000_000>,
}

impl Default for PassCaps {
    fn default() -> Self {
        Self {
            per_session: BoundedU32::new(16).expect("valid per-session pass cap"),
            per_function: BoundedU32::new(64).expect("valid per-function pass cap"),
            total: BoundedU32::new(1024).expect("valid total pass cap"),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceCallsPerPerson {
    pub requests_per_minute: BoundedU32<1, 1_000_000>,
    pub burst: BoundedU32<1, 1_000_000>,
}

impl Default for ServiceCallsPerPerson {
    fn default() -> Self {
        Self {
            requests_per_minute: BoundedU32::new(120).expect("valid request rate"),
            burst: BoundedU32::new(30).expect("valid burst"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceIdentity {
    pub role: LocalId,
    pub client_id: ExternalId,
    pub signing_key_ref: SecretReference,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionFunction {
    pub prefix: String,
    pub timeout_seconds: BoundedU32<1, 900>,
    pub callers: FunctionCallers,
    pub as_caller: Vec<ProductModule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_service: Option<ServiceAuthority>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionCallers {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageCaller>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machine: Vec<MachineCaller>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coordinator: Vec<CoordinatorCaller>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageCaller {
    pub sign_ins: UniqueList<LocalId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineCaller {
    pub client_id: ExternalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<LocalId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoordinatorCaller {
    pub client_id: ExternalId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductModule {
    pub product: LocalId,
    pub module: LocalId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceAuthority {
    pub role: LocalId,
    pub products: Vec<ProductModule>,
}

/// A projection of the runtime document. Its remaining members are checked by
/// Session. The functions block can be absent, stale, or in an older shape.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub person_audience: Option<String>,
    #[serde(default)]
    pub modules: Vec<SessionModule>,
    #[serde(default)]
    pub pages: Vec<SessionPage>,
    #[serde(default)]
    pub sign_ins: BTreeMap<LocalId, SessionSignIn>,
    #[serde(default)]
    pub secret_providers: SecretProvidersConfig,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionModule {
    pub id: LocalId,
    pub product: Option<LocalId>,
    pub prefix: String,
    pub audience: String,
    pub sign_ins: Option<UniqueList<LocalId>>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
pub struct SessionPage {
    pub prefix: String,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSignIn {
    pub client_id: Option<ExternalId>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

impl SessionView {
    pub fn module_audience<'a>(&'a self, module: &'a SessionModule) -> Option<&'a str> {
        if module.audience == "person" {
            self.person_audience.as_deref()
        } else {
            Some(&module.audience)
        }
    }
}
