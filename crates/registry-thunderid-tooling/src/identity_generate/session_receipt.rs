// SPDX-License-Identifier: Apache-2.0

//! Read-back contract for the generated identity receipt. It carries public
//! identity facts and secret references, never credentials.

use std::collections::BTreeMap;

use registry_platform_config::{AuthoredExpressions, SecretReference};
use registry_platform_yaml::{
    ApiVersion, Decoded, Digest, EnvelopeRule, Expect, ExternalId, FormatSpec, LocalId, Reader,
    Report, UniqueList, Url,
};
use serde::{Deserialize, Serialize};

use super::{RECEIPT_API_VERSION, RECEIPT_KIND};

pub const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: RECEIPT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(RECEIPT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

pub fn read(file: &str, bytes: &[u8]) -> Result<Decoded<SessionIdentityReceipt>, Report> {
    Reader::new(file)
        .with_hook(&mut AuthoredExpressions)
        .decode(bytes, &Expect::one(&FORMAT))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionIdentityReceipt {
    pub api_version: String,
    pub kind: String,
    pub issuer: Url,
    pub thunderid: ThunderId,
    pub inputs: ReceiptInputs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_bindings: Option<FunctionBindings>,
    pub clients: BTreeMap<ExternalId, Client>,
    pub users: BTreeMap<ExternalId, User>,
    pub required_environment: UniqueList<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_audience: Option<PersonAudience>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_apps: BTreeMap<ExternalId, SessionApp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub person_roles: BTreeMap<LocalId, registry_platform_config::session_scopes::PersonRole>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_exchange_clients: BTreeMap<ExternalId, SessionExchangeClient>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ThunderId {
    pub version: String,
    pub image: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptInputs {
    pub deployment: InputDigest,
    pub service: InputDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_runtime: Option<InputDigest>,
    pub facts: BTreeMap<LocalId, InputDigest>,
    pub public_jwks: BTreeMap<ExternalId, InputDigest>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct InputDigest {
    pub digest: Digest,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionBindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_audience: Option<String>,
    /// Dedicated outbound identities keyed by the service role. Older
    /// receipts omit this map and cannot affirm any service product binding.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_roles: BTreeMap<LocalId, ServiceRoleBinding>,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceRoleBinding {
    pub client_id: ExternalId,
    /// The product names as written in the functions' `asService.products`.
    pub products: BTreeMap<LocalId, ServiceProductBinding>,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceProductBinding {
    pub kind: LocalId,
    /// The inventory project for BReg and Evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub project: Option<LocalId>,
    pub access_profiles: UniqueList<LocalId>,
    pub audience: String,
    /// The scope union of the named profiles on this product. An empty set
    /// affirms those profiles require no scope in the token request.
    pub scopes: UniqueList<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Browser,
    Machine,
    Session,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Client {
    pub kind: ClientKind,
    pub sub: ExternalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<UniqueList<LocalId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_ref: Option<SecretReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_jwks_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<crate::identity_deployment::Side>,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UserKind {
    User,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct User {
    pub kind: UserKind,
    pub sub: ExternalId,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PersonAudience {
    pub products: UniqueList<LocalId>,
    pub audience: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionApp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<UniqueList<LocalId>>,
    pub audiences: UniqueList<String>,
    pub products: UniqueList<LocalId>,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionExchangeClient {
    pub roles: UniqueList<LocalId>,
    pub products: BTreeMap<LocalId, ServiceProductBinding>,
    pub audiences: UniqueList<String>,
    pub scopes: BTreeMap<ExternalId, UniqueList<String>>,
}
