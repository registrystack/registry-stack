// SPDX-License-Identifier: Apache-2.0

//! Strict extraction of the shared contextual-authorization claims.

use std::collections::HashSet;
use std::fmt;

use registry_platform_authcommon::FailedCheck;
use registry_platform_httputil::PeerPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{Claims, VerifiedToken};

const MAX_CLAIM_NAME_BYTES: usize = 128;
const MAX_CLAIM_VALUE_BYTES: usize = 512;
const MAX_PURPOSE_BYTES: usize = 128;
const MAX_BREG_PERMISSIONS: usize = 64;
const MAX_BREG_OPERATIONS: usize = 32;
const MAX_SCHEDULING_PERMISSIONS: usize = 64;
const MAX_SCHEDULING_ACTIONS: usize = 32;

/// Claim naming the assertion authority that signed the exchanged subject token.
///
/// The issuer derives the value from the verified `iss` of the subject token,
/// so a client can neither choose it nor forge it, and no first-party signer
/// may declare it as one of its own projected attributes. A token that was not
/// obtained by token exchange does not carry it at all.
pub const ASSERTION_ISSUER_CLAIM: &str = "registry_assertion_issuer";

/// Optional claim by which an issuer in the development posture marks the
/// assertions it signs. Its only meaningful value is `development`.
///
/// The issuer derives the value from its own posture, so a client cannot choose
/// it, and no first-party signer may declare it as one of its projected
/// attributes.
pub const POSTURE_CLAIM: &str = "registry_posture";

/// Machine-readable code for an assertion refused because it comes from a
/// development issuer.
pub const DEVELOPMENT_ASSERTION_CODE: &str = "platform.task-grant.development-assertion";

/// Whether the peer policy refuses the development mark on a verified token.
#[must_use]
pub fn refuses_development_assertion(token: &VerifiedToken, peer: PeerPolicy) -> bool {
    refuses_development_claim(token.claims.extra.get(POSTURE_CLAIM), peer)
}

/// Whether the peer policy refuses the value of a [`POSTURE_CLAIM`]. Callers
/// may use this to refuse tokens from a configured token endpoint without
/// relying on the token's claims to grant authority.
#[must_use]
pub fn refuses_development_claim(claim: Option<&Value>, peer: PeerPolicy) -> bool {
    peer == PeerPolicy::RefuseDevelopmentPeer
        && claim.and_then(Value::as_str) == Some(registry_platform_posture::DEVELOPMENT)
}

const REGISTERED_OR_AUTHENTICATION_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "azp",
    "client_id",
    "scope",
    "cnf",
    "act",
];

/// Names of the direct, top-level claims in the contextual-authorization profile.
///
/// A dot is a valid character in a claim name and remains literal. This keeps
/// the direct-claim behavior of existing Registry Stack resource servers.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimNames {
    pub actor_kind: String,
    pub purpose: String,
    pub grant_id: String,
    pub grant_source_issuer: String,
    pub grant_client: String,
    pub grant_resource: String,
    pub grant_exp: String,
    pub grant_bounds: String,
    pub approver: String,
}

impl Default for ClaimNames {
    fn default() -> Self {
        Self {
            actor_kind: "registry_actor_kind".to_owned(),
            purpose: "registry_purpose".to_owned(),
            grant_id: "registry_grant_id".to_owned(),
            grant_source_issuer: "registry_grant_source_issuer".to_owned(),
            grant_client: "registry_grant_client".to_owned(),
            grant_resource: "registry_grant_resource".to_owned(),
            grant_exp: "registry_grant_exp".to_owned(),
            grant_bounds: "registry_grant_bounds".to_owned(),
            approver: "registry_approver".to_owned(),
        }
    }
}

impl ClaimNames {
    /// Validate claim-name syntax and prevent one claim from serving two roles.
    pub fn validate(&self) -> Result<(), ClaimError> {
        let names = [
            &self.actor_kind,
            &self.purpose,
            &self.grant_id,
            &self.grant_source_issuer,
            &self.grant_client,
            &self.grant_resource,
            &self.grant_exp,
            &self.grant_bounds,
            &self.approver,
        ];
        if names.iter().any(|name| !valid_claim_name(name))
            || names
                .iter()
                .any(|name| REGISTERED_OR_AUTHENTICATION_CLAIMS.contains(&name.as_str()))
            || names.iter().any(|name| {
                name.as_str() == ASSERTION_ISSUER_CLAIM || name.as_str() == POSTURE_CLAIM
            })
            || names.iter().collect::<HashSet<_>>().len() != names.len()
        {
            return Err(ClaimError::InvalidNames);
        }
        Ok(())
    }

    fn core_grant_names(&self) -> [&str; 6] {
        [
            &self.grant_id,
            &self.grant_source_issuer,
            &self.grant_client,
            &self.grant_resource,
            &self.grant_exp,
            &self.grant_bounds,
        ]
    }
}

/// The kind of actor executing the authenticated operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Human,
    Agent,
    Service,
}

impl ActorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Service => "service",
        }
    }
}

/// A bounded BREG permission carried inside a signed grant.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BregPermission {
    collection: String,
    operations: Vec<String>,
}

impl BregPermission {
    #[must_use]
    pub fn collection(&self) -> &str {
        &self.collection
    }

    #[must_use]
    pub fn operations(&self) -> &[String] {
        &self.operations
    }
}

impl fmt::Debug for BregPermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BregPermission")
            .field("collection", &"<redacted>")
            .field("operation_count", &self.operations.len())
            .finish()
    }
}

/// A bounded Scheduling permission carried inside a signed grant.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulingPermission {
    service: String,
    location: String,
    actions: Vec<String>,
}

impl SchedulingPermission {
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    #[must_use]
    pub fn location(&self) -> &str {
        &self.location
    }

    #[must_use]
    pub fn actions(&self) -> &[String] {
        &self.actions
    }
}

impl fmt::Debug for SchedulingPermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SchedulingPermission")
            .field("service", &"<redacted>")
            .field("location", &"<redacted>")
            .field("action_count", &self.actions.len())
            .finish()
    }
}

/// Product-specific bounds carried by a task grant.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantBounds {
    Evidence {
        requirement: String,
    },
    Breg {
        permissions: Vec<BregPermission>,
    },
    Scheduling {
        permissions: Vec<SchedulingPermission>,
    },
}

impl GrantBounds {
    #[must_use]
    pub fn evidence_requirement(&self) -> Option<&str> {
        match self {
            Self::Evidence { requirement } => Some(requirement),
            Self::Breg { .. } | Self::Scheduling { .. } => None,
        }
    }

    #[must_use]
    pub fn breg_permissions(&self) -> Option<&[BregPermission]> {
        match self {
            Self::Evidence { .. } | Self::Scheduling { .. } => None,
            Self::Breg { permissions } => Some(permissions),
        }
    }

    #[must_use]
    pub fn scheduling_permissions(&self) -> Option<&[SchedulingPermission]> {
        match self {
            Self::Evidence { .. } | Self::Breg { .. } => None,
            Self::Scheduling { permissions } => Some(permissions),
        }
    }

    fn validate(&self) -> Result<(), ClaimError> {
        match self {
            Self::Evidence { requirement } => {
                validate_bound_value(requirement, MAX_CLAIM_VALUE_BYTES)
                    .then_some(())
                    .ok_or(ClaimError::Malformed(ClaimMember::GrantBounds))
            }
            Self::Breg { permissions } => {
                if permissions.is_empty() || permissions.len() > MAX_BREG_PERMISSIONS {
                    return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                }
                let mut collections = HashSet::with_capacity(permissions.len());
                for permission in permissions {
                    if !validate_bound_value(&permission.collection, MAX_CLAIM_VALUE_BYTES)
                        || !collections.insert(permission.collection.as_str())
                        || permission.operations.is_empty()
                        || permission.operations.len() > MAX_BREG_OPERATIONS
                    {
                        return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                    }
                    let mut operations = HashSet::with_capacity(permission.operations.len());
                    if permission.operations.iter().any(|operation| {
                        !valid_operation(operation) || !operations.insert(operation.as_str())
                    }) {
                        return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                    }
                }
                Ok(())
            }
            Self::Scheduling { permissions } => {
                if permissions.is_empty() || permissions.len() > MAX_SCHEDULING_PERMISSIONS {
                    return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                }
                let mut scopes = HashSet::with_capacity(permissions.len());
                for permission in permissions {
                    if !validate_bound_value(&permission.service, MAX_CLAIM_VALUE_BYTES)
                        || !validate_bound_value(&permission.location, MAX_CLAIM_VALUE_BYTES)
                        || !scopes
                            .insert((permission.service.as_str(), permission.location.as_str()))
                        || permission.actions.is_empty()
                        || permission.actions.len() > MAX_SCHEDULING_ACTIONS
                    {
                        return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                    }
                    let mut actions = HashSet::with_capacity(permission.actions.len());
                    if permission
                        .actions
                        .iter()
                        .any(|action| !valid_operation(action) || !actions.insert(action.as_str()))
                    {
                        return Err(ClaimError::Malformed(ClaimMember::GrantBounds));
                    }
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for GrantBounds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evidence { .. } => formatter
                .debug_struct("Evidence")
                .field("requirement", &"<redacted>")
                .finish(),
            Self::Breg { permissions } => formatter
                .debug_struct("Breg")
                .field("permission_count", &permissions.len())
                .finish(),
            Self::Scheduling { permissions } => formatter
                .debug_struct("Scheduling")
                .field("permission_count", &permissions.len())
                .finish(),
        }
    }
}

/// Verified, normalized task-grant claims.
#[derive(Clone, Eq, PartialEq)]
pub struct GrantClaims {
    principal: String,
    id: String,
    source_issuer: String,
    client: String,
    resource: String,
    purpose: String,
    exp: u64,
    bounds: GrantBounds,
    approver: String,
    development: bool,
}

impl GrantClaims {
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn source_issuer(&self) -> &str {
        &self.source_issuer
    }

    #[must_use]
    pub fn client(&self) -> &str {
        &self.client
    }

    #[must_use]
    pub fn resource(&self) -> &str {
        &self.resource
    }

    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    #[must_use]
    pub const fn exp(&self) -> u64 {
        self.exp
    }

    #[must_use]
    pub fn bounds(&self) -> &GrantBounds {
        &self.bounds
    }

    #[must_use]
    pub fn approver(&self) -> &str {
        &self.approver
    }

    /// Whether the issuer marked this assertion as coming from the development posture.
    #[must_use]
    pub const fn is_development(&self) -> bool {
        self.development
    }

    /// Bind immutable grant context to identities already selected by the verifier.
    ///
    /// Under [`PeerPolicy::RefuseDevelopmentPeer`] an assertion marked as coming from the
    /// development posture is refused. Under [`PeerPolicy::AcceptDevelopmentPeer`] the mark
    /// is not consulted.
    pub fn verify_context(
        &self,
        token: &VerifiedToken,
        verified_resource: &str,
        peer: PeerPolicy,
    ) -> Result<(), GrantContextError> {
        if self.development && peer == PeerPolicy::RefuseDevelopmentPeer {
            return Err(GrantContextError::DevelopmentAssertion);
        }
        let client = token
            .matched_client_id()
            .map_err(|_| GrantContextError::InvalidVerifiedClient)?
            .ok_or(GrantContextError::MissingVerifiedClient)?;
        if client != self.client {
            return Err(GrantContextError::ClientMismatch);
        }
        if verified_resource != self.resource {
            return Err(GrantContextError::ResourceMismatch);
        }
        Ok(())
    }

    /// [`Self::verify_context`] under [`PeerPolicy::RefuseDevelopmentPeer`], for a caller
    /// that has no runtime peer policy yet.
    pub fn verify_context_without_peer_policy(
        &self,
        token: &VerifiedToken,
        verified_resource: &str,
    ) -> Result<(), GrantContextError> {
        self.verify_context(token, verified_resource, PeerPolicy::RefuseDevelopmentPeer)
    }
}

impl fmt::Debug for GrantClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrantClaims")
            .field("principal", &"<redacted>")
            .field("id", &"<redacted>")
            .field("source_issuer", &"<redacted>")
            .field("client", &"<redacted>")
            .field("resource", &"<redacted>")
            .field("purpose", &"<redacted>")
            .field("exp", &self.exp)
            .field("bounds", &self.bounds)
            .field("approver", &"<redacted>")
            .field("development", &self.development)
            .finish()
    }
}

/// A fixed member label safe to include in errors and metrics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimMember {
    ActorKind,
    Principal,
    Purpose,
    TokenExpiration,
    GrantId,
    GrantSourceIssuer,
    GrantClient,
    GrantResource,
    GrantExpiration,
    GrantBounds,
    Approver,
    Posture,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ClaimError {
    #[error("contextual authorization claim names are invalid")]
    InvalidNames,
    #[error("required contextual authorization claim is missing")]
    Missing(ClaimMember),
    #[error("task grant claims are incomplete")]
    Partial,
    #[error("contextual authorization claim is malformed")]
    Malformed(ClaimMember),
    #[error("task grant has expired")]
    Expired,
}

impl ClaimError {
    /// The check a contextual-authorization claim refusal maps to.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(self) -> FailedCheck {
        match self {
            Self::Expired => FailedCheck::TaskGrantExpired,
            Self::Missing(ClaimMember::ActorKind) | Self::Malformed(ClaimMember::ActorKind) => {
                FailedCheck::ActorKind
            }
            Self::InvalidNames
            | Self::Partial
            | Self::Missing(
                ClaimMember::Principal
                | ClaimMember::Purpose
                | ClaimMember::TokenExpiration
                | ClaimMember::GrantId
                | ClaimMember::GrantSourceIssuer
                | ClaimMember::GrantClient
                | ClaimMember::GrantResource
                | ClaimMember::GrantExpiration
                | ClaimMember::GrantBounds
                | ClaimMember::Approver
                | ClaimMember::Posture,
            )
            | Self::Malformed(
                ClaimMember::Principal
                | ClaimMember::Purpose
                | ClaimMember::TokenExpiration
                | ClaimMember::GrantId
                | ClaimMember::GrantSourceIssuer
                | ClaimMember::GrantClient
                | ClaimMember::GrantResource
                | ClaimMember::GrantExpiration
                | ClaimMember::GrantBounds
                | ClaimMember::Approver
                | ClaimMember::Posture,
            ) => FailedCheck::TaskGrantClaims,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum MatchedClientError {
    #[error("verified client context is malformed")]
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum GrantContextError {
    #[error("verified client context is missing")]
    MissingVerifiedClient,
    #[error("verified client context is malformed")]
    InvalidVerifiedClient,
    #[error("task grant client does not match the verified client")]
    ClientMismatch,
    #[error("task grant resource does not match the verified resource")]
    ResourceMismatch,
    #[error("task grant was issued in the development posture")]
    DevelopmentAssertion,
}

/// Closed classification of a [`GrantContextError`] for callers that map
/// task-grant context failures onto product-specific client, resource, or
/// claim refusal errors without a fallback branch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantContextFailureClass {
    /// Verified client context is missing, malformed, or does not match the grant client.
    Client,
    /// Task grant resource does not match the verified resource.
    Resource,
    /// Task grant carries the development posture mark under a refusing peer policy.
    DevelopmentAssertion,
}

impl GrantContextError {
    /// The machine-readable code of a refusal that has one.
    #[must_use]
    pub const fn code(self) -> Option<&'static str> {
        match self {
            Self::DevelopmentAssertion => Some(DEVELOPMENT_ASSERTION_CODE),
            Self::MissingVerifiedClient
            | Self::InvalidVerifiedClient
            | Self::ClientMismatch
            | Self::ResourceMismatch => None,
        }
    }

    /// The check a task-grant context refusal maps to.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failed_check(self) -> FailedCheck {
        match self {
            Self::MissingVerifiedClient | Self::InvalidVerifiedClient => FailedCheck::TokenClient,
            Self::ClientMismatch | Self::ResourceMismatch => FailedCheck::TaskGrantBinding,
            Self::DevelopmentAssertion => FailedCheck::TaskGrantClaims,
        }
    }

    /// Exhaustive classification of this context failure inside the defining
    /// crate.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub const fn failure_class(self) -> GrantContextFailureClass {
        match self {
            Self::MissingVerifiedClient | Self::InvalidVerifiedClient | Self::ClientMismatch => {
                GrantContextFailureClass::Client
            }
            Self::ResourceMismatch => GrantContextFailureClass::Resource,
            Self::DevelopmentAssertion => GrantContextFailureClass::DevelopmentAssertion,
        }
    }
}

/// Extract the strict actor kind from a verified token.
pub fn actor_kind(claims: &Claims, names: &ClaimNames) -> Result<ActorKind, ClaimError> {
    names.validate()?;
    match claims.extra.get(&names.actor_kind) {
        None => Err(ClaimError::Missing(ClaimMember::ActorKind)),
        Some(Value::String(value)) if value == "human" => Ok(ActorKind::Human),
        Some(Value::String(value)) if value == "agent" => Ok(ActorKind::Agent),
        Some(Value::String(value)) if value == "service" => Ok(ActorKind::Service),
        Some(_) => Err(ClaimError::Malformed(ClaimMember::ActorKind)),
    }
}

/// Extract a complete task grant from verified claims.
///
/// Only the seven `registry_grant_*` members detect grant presence. A purpose
/// or actor-kind claim by itself belongs to an ordinary standing service token
/// and returns `Ok(None)`.
pub fn grant_claims(
    claims: &Claims,
    names: &ClaimNames,
    now_unix: u64,
) -> Result<Option<GrantClaims>, ClaimError> {
    names.validate()?;
    let core = names.core_grant_names();
    let present = core
        .iter()
        .filter(|name| claims.extra.contains_key(**name))
        .count();
    if present == 0 {
        return Ok(None);
    }
    if present != core.len() {
        return Err(ClaimError::Partial);
    }

    let principal = required_standard_string(
        claims.sub.as_deref(),
        ClaimMember::Principal,
        MAX_CLAIM_VALUE_BYTES,
    )?;
    let id = required_extra_string(claims, &names.grant_id, ClaimMember::GrantId)?;
    let source_issuer = required_extra_string(
        claims,
        &names.grant_source_issuer,
        ClaimMember::GrantSourceIssuer,
    )?;
    let client = required_extra_string(claims, &names.grant_client, ClaimMember::GrantClient)?;
    let resource =
        required_extra_string(claims, &names.grant_resource, ClaimMember::GrantResource)?;
    let purpose = required_extra_string_with_bound(
        claims,
        &names.purpose,
        ClaimMember::Purpose,
        MAX_PURPOSE_BYTES,
    )?;
    if !valid_purpose(&purpose) {
        return Err(ClaimError::Malformed(ClaimMember::Purpose));
    }
    let token_exp = claims
        .exp
        .ok_or(ClaimError::Missing(ClaimMember::TokenExpiration))
        .and_then(|value| {
            u64::try_from(value)
                .ok()
                .filter(|value| *value > 0)
                .ok_or(ClaimError::Malformed(ClaimMember::TokenExpiration))
        })?;
    let grant_exp = required_unix_timestamp(claims, &names.grant_exp)?;
    if now_unix >= token_exp.min(grant_exp) {
        return Err(ClaimError::Expired);
    }
    let bounds_value = claims
        .extra
        .get(&names.grant_bounds)
        .ok_or(ClaimError::Missing(ClaimMember::GrantBounds))?;
    let bounds: GrantBounds = serde_json::from_value(bounds_value.clone())
        .map_err(|_| ClaimError::Malformed(ClaimMember::GrantBounds))?;
    bounds.validate()?;
    let approver = required_extra_string(claims, &names.approver, ClaimMember::Approver)?;
    let development = match claims.extra.get(POSTURE_CLAIM) {
        None => false,
        Some(Value::String(value)) if value == registry_platform_posture::DEVELOPMENT => true,
        Some(_) => return Err(ClaimError::Malformed(ClaimMember::Posture)),
    };

    Ok(Some(GrantClaims {
        principal,
        id,
        source_issuer,
        client,
        resource,
        purpose,
        exp: grant_exp,
        bounds,
        approver,
        development,
    }))
}

fn required_extra_string(
    claims: &Claims,
    name: &str,
    member: ClaimMember,
) -> Result<String, ClaimError> {
    required_extra_string_with_bound(claims, name, member, MAX_CLAIM_VALUE_BYTES)
}

fn required_extra_string_with_bound(
    claims: &Claims,
    name: &str,
    member: ClaimMember,
    maximum_bytes: usize,
) -> Result<String, ClaimError> {
    match claims.extra.get(name) {
        None => Err(ClaimError::Missing(member)),
        Some(Value::String(value)) if valid_text(value, maximum_bytes) => Ok(value.clone()),
        Some(_) => Err(ClaimError::Malformed(member)),
    }
}

fn required_standard_string(
    value: Option<&str>,
    member: ClaimMember,
    maximum_bytes: usize,
) -> Result<String, ClaimError> {
    match value {
        None => Err(ClaimError::Missing(member)),
        Some(value) if valid_text(value, maximum_bytes) => Ok(value.to_owned()),
        Some(_) => Err(ClaimError::Malformed(member)),
    }
}

fn required_unix_timestamp(claims: &Claims, name: &str) -> Result<u64, ClaimError> {
    let value = claims
        .extra
        .get(name)
        .ok_or(ClaimError::Missing(ClaimMember::GrantExpiration))?;
    value
        .as_u64()
        .filter(|value| *value > 0 && *value <= i64::MAX as u64)
        .ok_or(ClaimError::Malformed(ClaimMember::GrantExpiration))
}

fn valid_claim_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_CLAIM_NAME_BYTES
        && matches!(bytes.first(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn valid_text(value: &str, maximum_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= maximum_bytes && !value.chars().any(char::is_control)
}

fn validate_bound_value(value: &str, maximum_bytes: usize) -> bool {
    valid_text(value, maximum_bytes)
        && !value.contains('*')
        && !value.chars().any(char::is_whitespace)
}

fn valid_operation(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && value.len() <= MAX_PURPOSE_BYTES
        && !value.contains('*')
        && bytes.all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b':' | b'-')
        })
}

fn valid_purpose(value: &str) -> bool {
    valid_operation(value)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Map};

    use super::*;
    use crate::Audience;

    fn claims(extra: Value) -> Claims {
        Claims {
            sub: Some("principal-canary".to_owned()),
            iss: Some("https://issuer.example".to_owned()),
            aud: Some(Audience::One("urn:registry:breg".to_owned())),
            exp: Some(2_000),
            iat: Some(1_000),
            nbf: None,
            azp: Some("agent-client".to_owned()),
            client_id: None,
            extra: extra.as_object().cloned().unwrap_or_else(Map::new),
        }
    }

    fn complete_grant(bounds: Value) -> Value {
        json!({
            "registry_actor_kind": "agent",
            "registry_grant_id": "grant-canary",
            "registry_grant_source_issuer": "https://casework.example",
            "registry_grant_client": "agent-client",
            "registry_grant_resource": "urn:registry:breg",
            "registry_grant_exp": 1_900,
            "registry_grant_bounds": bounds,
            "registry_purpose": "record-review",
            "registry_approver": "h:approver-canary"
        })
    }

    fn complete_grant_claims() -> Claims {
        claims(complete_grant(
            json!({"type":"evidence","requirement":"urn:requirement:one"}),
        ))
    }

    fn string_grant_members() -> [(&'static str, ClaimMember, usize); 6] {
        [
            ("sub", ClaimMember::Principal, MAX_CLAIM_VALUE_BYTES),
            (
                "registry_grant_id",
                ClaimMember::GrantId,
                MAX_CLAIM_VALUE_BYTES,
            ),
            (
                "registry_grant_source_issuer",
                ClaimMember::GrantSourceIssuer,
                MAX_CLAIM_VALUE_BYTES,
            ),
            (
                "registry_grant_client",
                ClaimMember::GrantClient,
                MAX_CLAIM_VALUE_BYTES,
            ),
            (
                "registry_grant_resource",
                ClaimMember::GrantResource,
                MAX_CLAIM_VALUE_BYTES,
            ),
            ("registry_purpose", ClaimMember::Purpose, MAX_PURPOSE_BYTES),
        ]
    }

    fn set_string_grant_member(input: &mut Claims, name: &str, value: String) {
        if name == "sub" {
            input.sub = Some(value);
        } else {
            input.extra.insert(name.to_owned(), Value::String(value));
        }
    }

    #[test]
    fn standing_service_token_with_purpose_has_no_grant() {
        let input = claims(json!({
            "registry_actor_kind": "service",
            "registry_purpose": "registry-operations"
        }));
        assert_eq!(
            actor_kind(&input, &ClaimNames::default()),
            Ok(ActorKind::Service)
        );
        assert_eq!(
            grant_claims(&input, &ClaimNames::default(), 1_500),
            Ok(None)
        );
    }

    #[test]
    fn any_partial_core_grant_set_is_rejected() {
        for name in ClaimNames::default().core_grant_names() {
            let mut extra = Map::new();
            extra.insert(name.to_owned(), json!("present"));
            let input = claims(Value::Object(extra));
            assert_eq!(
                grant_claims(&input, &ClaimNames::default(), 1_500),
                Err(ClaimError::Partial)
            );
        }
    }

    #[test]
    fn grant_requires_source_issuer() {
        let mut extra =
            complete_grant(json!({"type":"evidence","requirement":"urn:requirement:one"}));
        let grant = grant_claims(&claims(extra.clone()), &ClaimNames::default(), 1_500)
            .expect("the grant is valid")
            .expect("the grant is present");
        assert_eq!(grant.source_issuer(), "https://casework.example");
        extra
            .as_object_mut()
            .expect("grant object")
            .remove("registry_grant_source_issuer");
        assert_eq!(
            grant_claims(&claims(extra), &ClaimNames::default(), 1_500),
            Err(ClaimError::Partial)
        );
    }

    #[test]
    fn grant_without_approver_is_rejected() {
        let mut grant =
            complete_grant(json!({"type":"evidence","requirement":"urn:requirement:one"}));
        grant
            .as_object_mut()
            .expect("grant is an object")
            .remove("registry_approver");

        assert_eq!(
            grant_claims(&claims(grant), &ClaimNames::default(), 1_500),
            Err(ClaimError::Missing(ClaimMember::Approver))
        );
    }

    #[test]
    fn grant_without_purpose_is_rejected_as_missing() {
        let mut grant =
            complete_grant(json!({"type":"evidence","requirement":"urn:requirement:one"}));
        grant
            .as_object_mut()
            .expect("grant is an object")
            .remove("registry_purpose");

        assert_eq!(
            grant_claims(&claims(grant), &ClaimNames::default(), 1_500),
            Err(ClaimError::Missing(ClaimMember::Purpose))
        );
    }

    #[test]
    fn empty_grant_string_members_are_rejected() {
        for (name, member, _) in string_grant_members() {
            let mut input = complete_grant_claims();
            set_string_grant_member(&mut input, name, String::new());

            assert_eq!(
                grant_claims(&input, &ClaimNames::default(), 1_500),
                Err(ClaimError::Malformed(member))
            );
        }
    }

    #[test]
    fn non_string_grant_members_are_rejected() {
        for invalid in [json!(7), json!([]), json!({})] {
            for (name, member, _) in string_grant_members() {
                if name == "sub" {
                    // `Claims::sub` is typed, so non-strings are refused before
                    // `grant_claims` can assign a `ClaimMember` to the failure.
                    let mut raw = serde_json::to_value(complete_grant_claims())
                        .expect("complete grant claims serialize");
                    raw["sub"] = invalid.clone();
                    assert!(serde_json::from_value::<Claims>(raw).is_err());
                } else {
                    let mut input = complete_grant_claims();
                    input.extra.insert(name.to_owned(), invalid.clone());
                    assert_eq!(
                        grant_claims(&input, &ClaimNames::default(), 1_500),
                        Err(ClaimError::Malformed(member))
                    );
                }
            }
        }
    }

    #[test]
    fn grant_string_member_length_boundaries_are_enforced() {
        for (name, member, maximum_bytes) in string_grant_members() {
            let mut at_limit = complete_grant_claims();
            set_string_grant_member(&mut at_limit, name, "a".repeat(maximum_bytes));
            assert_eq!(
                grant_claims(&at_limit, &ClaimNames::default(), 1_500).map(|grant| grant.is_some()),
                Ok(true)
            );

            let mut over_limit = complete_grant_claims();
            set_string_grant_member(&mut over_limit, name, "a".repeat(maximum_bytes + 1));
            assert_eq!(
                grant_claims(&over_limit, &ClaimNames::default(), 1_500),
                Err(ClaimError::Malformed(member))
            );
        }
    }

    #[test]
    fn control_characters_in_grant_string_members_are_rejected() {
        for (name, member, _) in string_grant_members() {
            let mut input = complete_grant_claims();
            set_string_grant_member(&mut input, name, "value\u{0000}".to_owned());

            assert_eq!(
                grant_claims(&input, &ClaimNames::default(), 1_500),
                Err(ClaimError::Malformed(member))
            );
        }
    }

    #[test]
    fn purpose_must_be_a_valid_code() {
        let mut input = complete_grant_claims();
        input.extra.insert(
            "registry_purpose".to_owned(),
            Value::String("record review".to_owned()),
        );

        assert_eq!(
            grant_claims(&input, &ClaimNames::default(), 1_500),
            Err(ClaimError::Malformed(ClaimMember::Purpose))
        );
    }

    #[test]
    fn custom_direct_names_map_without_nested_path_interpretation() {
        let names = ClaimNames {
            actor_kind: "custom.actor".to_owned(),
            purpose: "custom.purpose".to_owned(),
            grant_id: "custom.grant_id".to_owned(),
            grant_source_issuer: "custom.grant_source_issuer".to_owned(),
            grant_client: "custom.grant_client".to_owned(),
            grant_resource: "custom.grant_resource".to_owned(),
            grant_exp: "custom.grant_exp".to_owned(),
            grant_bounds: "custom.grant_bounds".to_owned(),
            approver: "custom.approver".to_owned(),
        };
        let input = claims(json!({
            "custom.actor": "agent",
            "custom.purpose": "record-review",
            "custom.grant_id": "grant-canary",
            "custom.grant_source_issuer": "https://casework.example",
            "custom.grant_client": "agent-client",
            "custom.grant_resource": "urn:registry:breg",
            "custom.grant_exp": 1900,
            "custom.grant_bounds": {"type":"evidence","requirement":"urn:requirement:one"},
            "custom.approver": "h:approver-canary"
        }));
        let grant = grant_claims(&input, &names, 1_500)
            .expect("custom names are valid")
            .expect("grant is present");
        assert_eq!(grant.id(), "grant-canary");
        assert_eq!(actor_kind(&input, &names), Ok(ActorKind::Agent));
    }

    #[test]
    fn overlapping_or_registered_claim_names_are_rejected() {
        let overlapping = ClaimNames {
            grant_id: "registry_purpose".to_owned(),
            ..ClaimNames::default()
        };
        assert_eq!(overlapping.validate(), Err(ClaimError::InvalidNames));

        let shadowing = ClaimNames {
            grant_id: "sub".to_owned(),
            ..ClaimNames::default()
        };
        assert_eq!(shadowing.validate(), Err(ClaimError::InvalidNames));

        let assertion_provenance = ClaimNames {
            grant_id: ASSERTION_ISSUER_CLAIM.to_owned(),
            ..ClaimNames::default()
        };
        assert_eq!(
            assertion_provenance.validate(),
            Err(ClaimError::InvalidNames)
        );
    }

    #[test]
    fn claim_name_deserialization_rejects_unknown_fields() {
        let value = serde_json::to_value(ClaimNames::default()).expect("serializes");
        let mut object = value.as_object().cloned().expect("object");
        object.insert("legacyGrant".to_owned(), json!("legacy_grant"));
        assert!(serde_json::from_value::<ClaimNames>(Value::Object(object)).is_err());
    }

    #[test]
    fn partial_claim_name_configuration_keeps_fixed_defaults() {
        let names: ClaimNames = serde_json::from_value(json!({"grantId":"foreign_grant"}))
            .expect("known partial override is accepted");
        assert_eq!(names.grant_id, "foreign_grant");
        assert_eq!(names.purpose, "registry_purpose");
        assert_eq!(names.grant_bounds, "registry_grant_bounds");
    }

    #[test]
    fn actor_kind_is_strict() {
        let input = claims(json!({"registry_actor_kind":"Agent"}));
        assert_eq!(
            actor_kind(&input, &ClaimNames::default()),
            Err(ClaimError::Malformed(ClaimMember::ActorKind))
        );
    }

    #[test]
    fn non_string_actor_kind_is_rejected() {
        let input = claims(json!({"registry_actor_kind":["agent"]}));
        assert_eq!(
            actor_kind(&input, &ClaimNames::default()),
            Err(ClaimError::Malformed(ClaimMember::ActorKind))
        );
    }

    #[test]
    fn expiry_uses_earlier_token_or_grant_deadline_and_refuses_exact_deadline() {
        let input = claims(complete_grant(
            json!({"type":"evidence","requirement":"urn:requirement:one"}),
        ));
        assert!(grant_claims(&input, &ClaimNames::default(), 1_899).is_ok());
        assert_eq!(
            grant_claims(&input, &ClaimNames::default(), 1_900),
            Err(ClaimError::Expired)
        );

        let mut earlier_token = input;
        earlier_token.exp = Some(1_800);
        assert_eq!(
            grant_claims(&earlier_token, &ClaimNames::default(), 1_800),
            Err(ClaimError::Expired)
        );
    }

    #[test]
    fn missing_or_non_integer_or_overflowing_expiration_is_rejected() {
        let bounds = json!({"type":"evidence","requirement":"urn:requirement:one"});
        let mut missing_token_exp = claims(complete_grant(bounds.clone()));
        missing_token_exp.exp = None;
        assert_eq!(
            grant_claims(&missing_token_exp, &ClaimNames::default(), 1_500),
            Err(ClaimError::Missing(ClaimMember::TokenExpiration))
        );

        let mut missing_grant_exp = complete_grant(bounds.clone());
        missing_grant_exp
            .as_object_mut()
            .expect("grant object")
            .remove("registry_grant_exp");
        assert_eq!(
            grant_claims(&claims(missing_grant_exp), &ClaimNames::default(), 1_500),
            Err(ClaimError::Partial)
        );

        for invalid in [json!(0), json!(-1), json!(1900.5), json!(u64::MAX)] {
            let mut extra = complete_grant(bounds.clone());
            extra["registry_grant_exp"] = invalid;
            assert_eq!(
                grant_claims(&claims(extra), &ClaimNames::default(), 1_500),
                Err(ClaimError::Malformed(ClaimMember::GrantExpiration))
            );
        }
    }

    #[test]
    fn grant_bounds_variants_are_distinct_and_strict() {
        let evidence = claims(complete_grant(
            json!({"type":"evidence","requirement":"urn:requirement:one"}),
        ));
        let evidence_bounds = grant_claims(&evidence, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present")
            .bounds()
            .clone();
        assert!(matches!(evidence_bounds, GrantBounds::Evidence { .. }));
        assert!(evidence_bounds.breg_permissions().is_none());
        assert!(evidence_bounds.scheduling_permissions().is_none());

        let breg = claims(complete_grant(json!({
            "type":"breg",
            "permissions":[{"collection":"person.reviewer","operations":["get","patch"]}]
        })));
        let breg_bounds = grant_claims(&breg, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present")
            .bounds()
            .clone();
        assert!(matches!(breg_bounds, GrantBounds::Breg { .. }));
        assert!(breg_bounds.evidence_requirement().is_none());
        assert!(breg_bounds.scheduling_permissions().is_none());

        let scheduling = claims(complete_grant(json!({
            "type":"scheduling",
            "permissions":[{
                "service":"urn:service:intake",
                "location":"urn:location:north-counter",
                "actions":["book","hold","cancel"]
            }]
        })));
        let scheduling_bounds = grant_claims(&scheduling, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present")
            .bounds()
            .clone();
        assert!(matches!(scheduling_bounds, GrantBounds::Scheduling { .. }));
        assert!(scheduling_bounds.evidence_requirement().is_none());
        assert!(scheduling_bounds.breg_permissions().is_none());

        for invalid in [
            json!({"type":"evidence","requirement":"*"}),
            json!({"type":"evidence","requirement":"urn:one","extra":true}),
            json!({"type":"breg","permissions":[]}),
            json!({"type":"breg","permissions":[{"collection":"person.*","operations":["get"]}]}),
            json!({"type":"breg","permissions":[{"collection":"person.reviewer","operations":[]}]}),
            json!({"type":"breg","permissions":[{"collection":"person.reviewer","operations":["*"]}]}),
            json!({"type":"scheduling","permissions":[]}),
            json!({"type":"scheduling","permissions":[{"service":"intake counter","location":"north","actions":["book"]}]}),
            json!({"type":"scheduling","permissions":[{"service":"intake*","location":"north","actions":["book"]}]}),
            json!({"type":"scheduling","permissions":[{"service":"intake","location":"north","actions":[]}]}),
            json!({"type":"scheduling","permissions":[{"service":"intake","location":"north","actions":["Book"]}]}),
            json!({"type":"scheduling","permissions":[
                {"service":"intake","location":"north","actions":["book"]},
                {"service":"intake","location":"north","actions":["hold"]}
            ]}),
            json!({"type":"scheduling","permissions":[{"service":"intake","location":"north","actions":["book","book"]}]}),
        ] {
            assert_eq!(
                grant_claims(
                    &claims(complete_grant(invalid)),
                    &ClaimNames::default(),
                    1_500
                ),
                Err(ClaimError::Malformed(ClaimMember::GrantBounds))
            );
        }
    }

    #[test]
    fn scheduling_permission_cardinality_bounds_are_enforced() {
        let at_limit = json!({
            "type":"scheduling",
            "permissions":(0..MAX_SCHEDULING_PERMISSIONS)
                .map(|index| json!({
                    "service": format!("urn:service:{index}"),
                    "location": "north",
                    "actions": (0..MAX_SCHEDULING_ACTIONS)
                        .map(|action| format!("book.{action}"))
                        .collect::<Vec<_>>()
                }))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            grant_claims(
                &claims(complete_grant(at_limit)),
                &ClaimNames::default(),
                1_500
            )
            .map(|grant| grant.is_some()),
            Ok(true)
        );

        let over_limit = json!({
            "type":"scheduling",
            "permissions":(0..=MAX_SCHEDULING_PERMISSIONS)
                .map(|index| json!({
                    "service": format!("urn:service:{index}"),
                    "location": "north",
                    "actions": ["book"]
                }))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            grant_claims(
                &claims(complete_grant(over_limit)),
                &ClaimNames::default(),
                1_500
            ),
            Err(ClaimError::Malformed(ClaimMember::GrantBounds))
        );

        let over_actions = json!({
            "type":"scheduling",
            "permissions":[{
                "service":"urn:service:intake",
                "location":"north",
                "actions":(0..=MAX_SCHEDULING_ACTIONS)
                    .map(|action| format!("book.{action}"))
                    .collect::<Vec<_>>()
            }]
        });
        assert_eq!(
            grant_claims(
                &claims(complete_grant(over_actions)),
                &ClaimNames::default(),
                1_500
            ),
            Err(ClaimError::Malformed(ClaimMember::GrantBounds))
        );
    }

    #[test]
    fn scheduling_value_boundaries_and_unknown_fields_are_enforced() {
        let at_bound = json!({
            "type":"scheduling",
            "permissions":[{
                "service":"s".repeat(MAX_CLAIM_VALUE_BYTES),
                "location":"l".repeat(MAX_CLAIM_VALUE_BYTES),
                "actions":["a".repeat(MAX_PURPOSE_BYTES)]
            }]
        });
        assert_eq!(
            grant_claims(
                &claims(complete_grant(at_bound)),
                &ClaimNames::default(),
                1_500
            )
            .map(|grant| grant.is_some()),
            Ok(true)
        );

        for (over_service, over_location, over_action) in [
            (Some("s".repeat(MAX_CLAIM_VALUE_BYTES + 1)), None, None),
            (None, Some("l".repeat(MAX_CLAIM_VALUE_BYTES + 1)), None),
            (None, None, Some("a".repeat(MAX_PURPOSE_BYTES + 1))),
        ] {
            let permission = json!({
                "service": over_service.unwrap_or_else(|| "urn:service:intake".to_owned()),
                "location": over_location.unwrap_or_else(|| "north".to_owned()),
                "actions": [over_action.unwrap_or_else(|| "book".to_owned())]
            });
            assert_eq!(
                grant_claims(
                    &claims(complete_grant(json!({
                        "type":"scheduling","permissions":[permission]
                    }))),
                    &ClaimNames::default(),
                    1_500
                ),
                Err(ClaimError::Malformed(ClaimMember::GrantBounds))
            );
        }

        // Unknown members are refused at the union level and inside a
        // permission value alike.
        for permission_extra in [
            json!({"type":"scheduling","permissions":[
                {"service":"intake","location":"north","actions":["book"],"extra":true}
            ]}),
            json!({"type":"scheduling","permissions":[
                {"service":"intake","location":"north","actions":["book"]}
            ],"extra":true}),
        ] {
            assert_eq!(
                grant_claims(
                    &claims(complete_grant(permission_extra)),
                    &ClaimNames::default(),
                    1_500
                ),
                Err(ClaimError::Malformed(ClaimMember::GrantBounds))
            );
        }
    }

    #[test]
    fn the_scheduling_tag_round_trips_through_serde() {
        let bounds = GrantBounds::Scheduling {
            permissions: vec![SchedulingPermission {
                service: "urn:service:intake".to_owned(),
                location: "urn:location:north-counter".to_owned(),
                actions: vec!["book".to_owned(), "hold.cancel".to_owned()],
            }],
        };
        let wire = serde_json::to_value(&bounds).expect("serializes");
        assert_eq!(
            wire,
            json!({
                "type":"scheduling",
                "permissions":[{
                    "service":"urn:service:intake",
                    "location":"urn:location:north-counter",
                    "actions":["book","hold.cancel"]
                }]
            })
        );
        let parsed = serde_json::from_value::<GrantBounds>(wire.clone()).expect("round trips");
        assert_eq!(parsed, bounds);
        // A write-side regression that changed the tag spelling would stop
        // parsing before any validation runs.
        assert!(serde_json::from_value::<GrantBounds>(json!({
            "type":"Scheduling",
            "permissions":[{"service":"intake","location":"north","actions":["book"]}]
        }))
        .is_err());
    }

    #[test]
    fn context_binding_uses_normalized_verified_client_and_exact_resource() {
        let input = claims(complete_grant(json!({
            "type":"breg",
            "permissions":[{"collection":"person.reviewer","operations":["get"]}]
        })));
        let grant = grant_claims(&input, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present");
        let token = VerifiedToken {
            claims: input,
            matched_client: Some("azp:agent-client".to_owned()),
            scopes: Vec::new(),
        };
        assert_eq!(
            grant.verify_context_without_peer_policy(&token, "urn:registry:breg"),
            Ok(())
        );
        assert_eq!(
            grant.verify_context_without_peer_policy(&token, "urn:registry:other"),
            Err(GrantContextError::ResourceMismatch)
        );

        let client_id_token = VerifiedToken {
            claims: token.claims.clone(),
            matched_client: Some("client_id:agent-client".to_owned()),
            scopes: Vec::new(),
        };
        assert_eq!(
            grant.verify_context_without_peer_policy(&client_id_token, "urn:registry:breg"),
            Ok(())
        );

        let missing = VerifiedToken {
            claims: token.claims.clone(),
            matched_client: None,
            scopes: Vec::new(),
        };
        assert_eq!(
            grant.verify_context_without_peer_policy(&missing, "urn:registry:breg"),
            Err(GrantContextError::MissingVerifiedClient)
        );

        let malformed = VerifiedToken {
            claims: token.claims.clone(),
            matched_client: Some("agent-client".to_owned()),
            scopes: Vec::new(),
        };
        assert_eq!(
            grant.verify_context_without_peer_policy(&malformed, "urn:registry:breg"),
            Err(GrantContextError::InvalidVerifiedClient)
        );
    }

    fn posture_grant_and_token(
        posture: Option<Value>,
    ) -> Result<(GrantClaims, VerifiedToken), ClaimError> {
        let mut extra =
            complete_grant(json!({"type":"evidence","requirement":"urn:requirement:one"}));
        if let Some(posture) = posture {
            extra[POSTURE_CLAIM] = posture;
        }
        let input = claims(extra);
        let grant = grant_claims(&input, &ClaimNames::default(), 1_500)?.expect("present");
        let token = VerifiedToken {
            claims: input,
            matched_client: Some("azp:agent-client".to_owned()),
            scopes: Vec::new(),
        };
        Ok((grant, token))
    }

    #[test]
    fn the_peer_policy_decides_whether_a_development_assertion_is_accepted() {
        use registry_platform_httputil::PeerPolicy::{
            AcceptDevelopmentPeer, RefuseDevelopmentPeer,
        };
        let resource = "urn:registry:breg";
        let (ordinary, ordinary_token) = posture_grant_and_token(None).unwrap();
        let (development, development_token) =
            posture_grant_and_token(Some(json!("development"))).unwrap();
        assert_eq!(
            ordinary.verify_context(&ordinary_token, resource, RefuseDevelopmentPeer),
            Ok(())
        );
        assert_eq!(
            ordinary.verify_context(&ordinary_token, resource, AcceptDevelopmentPeer),
            Ok(())
        );
        assert_eq!(
            development.verify_context(&development_token, resource, RefuseDevelopmentPeer),
            Err(GrantContextError::DevelopmentAssertion)
        );
        assert_eq!(
            development.verify_context(&development_token, resource, AcceptDevelopmentPeer),
            Ok(())
        );
        assert_eq!(
            development.verify_context_without_peer_policy(&development_token, resource),
            Err(GrantContextError::DevelopmentAssertion)
        );
        assert_eq!(
            ordinary.verify_context_without_peer_policy(&ordinary_token, resource),
            Ok(())
        );
    }

    #[test]
    fn a_posture_claim_other_than_development_is_malformed() {
        for value in [
            json!("production"),
            json!("Development"),
            json!(""),
            json!(true),
            json!(1),
            json!(["development"]),
            json!(null),
        ] {
            assert_eq!(
                posture_grant_and_token(Some(value.clone())).map(|_| ()),
                Err(ClaimError::Malformed(ClaimMember::Posture)),
                "{value}"
            );
        }
    }

    #[test]
    fn the_posture_claim_name_cannot_serve_another_role() {
        let names = ClaimNames {
            purpose: POSTURE_CLAIM.to_owned(),
            ..ClaimNames::default()
        };
        assert_eq!(names.validate(), Err(ClaimError::InvalidNames));
    }

    #[test]
    fn the_development_assertion_refusal_has_its_own_code() {
        assert_eq!(
            GrantContextError::DevelopmentAssertion.code(),
            Some("platform.task-grant.development-assertion")
        );
        assert_eq!(GrantContextError::ClientMismatch.code(), None);
    }

    #[test]
    fn grant_debug_redacts_claim_values() {
        let input = claims(complete_grant(
            json!({"type":"evidence","requirement":"sensitive-requirement-canary"}),
        ));
        let grant = grant_claims(&input, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present");
        let rendered = format!("{grant:?}");
        for canary in [
            "principal-canary",
            "grant-canary",
            "agent-client",
            "sensitive-requirement-canary",
            "approver-canary",
        ] {
            assert!(!rendered.contains(canary));
        }
    }

    #[test]
    fn scheduling_debug_redacts_service_location_and_actions() {
        let input = claims(complete_grant(json!({
            "type":"scheduling",
            "permissions":[{
                "service":"sensitive-service-canary",
                "location":"sensitive-location-canary",
                "actions":["sensitive-action-canary"]
            }]
        })));
        let grant = grant_claims(&input, &ClaimNames::default(), 1_500)
            .expect("valid")
            .expect("present");
        let rendered = format!("{:?}", grant.bounds());
        for canary in [
            "sensitive-service-canary",
            "sensitive-location-canary",
            "sensitive-action-canary",
        ] {
            assert!(!rendered.contains(canary));
        }
    }

    #[test]
    fn claim_and_grant_context_errors_map_every_variant_to_its_failed_check() {
        assert_eq!(
            ClaimError::Expired.failed_check(),
            FailedCheck::TaskGrantExpired
        );
        assert_eq!(
            ClaimError::InvalidNames.failed_check(),
            FailedCheck::TaskGrantClaims
        );
        assert_eq!(
            ClaimError::Partial.failed_check(),
            FailedCheck::TaskGrantClaims
        );
        assert_eq!(
            ClaimError::Missing(ClaimMember::ActorKind).failed_check(),
            FailedCheck::ActorKind
        );
        assert_eq!(
            ClaimError::Malformed(ClaimMember::ActorKind).failed_check(),
            FailedCheck::ActorKind
        );
        for member in [
            ClaimMember::Principal,
            ClaimMember::Purpose,
            ClaimMember::TokenExpiration,
            ClaimMember::GrantId,
            ClaimMember::GrantSourceIssuer,
            ClaimMember::GrantClient,
            ClaimMember::GrantResource,
            ClaimMember::GrantExpiration,
            ClaimMember::GrantBounds,
            ClaimMember::Approver,
            ClaimMember::Posture,
        ] {
            assert_eq!(
                ClaimError::Missing(member).failed_check(),
                FailedCheck::TaskGrantClaims,
                "{member:?}"
            );
            assert_eq!(
                ClaimError::Malformed(member).failed_check(),
                FailedCheck::TaskGrantClaims,
                "{member:?}"
            );
        }

        assert_eq!(
            GrantContextError::ClientMismatch.failed_check(),
            FailedCheck::TaskGrantBinding
        );
        assert_eq!(
            GrantContextError::ResourceMismatch.failed_check(),
            FailedCheck::TaskGrantBinding
        );
        assert_eq!(
            GrantContextError::MissingVerifiedClient.failed_check(),
            FailedCheck::TokenClient
        );
        assert_eq!(
            GrantContextError::InvalidVerifiedClient.failed_check(),
            FailedCheck::TokenClient
        );
        assert_eq!(
            GrantContextError::DevelopmentAssertion.failed_check(),
            FailedCheck::TaskGrantClaims
        );
        assert_eq!(
            GrantContextError::MissingVerifiedClient.failure_class(),
            GrantContextFailureClass::Client
        );
        assert_eq!(
            GrantContextError::InvalidVerifiedClient.failure_class(),
            GrantContextFailureClass::Client
        );
        assert_eq!(
            GrantContextError::ClientMismatch.failure_class(),
            GrantContextFailureClass::Client
        );
        assert_eq!(
            GrantContextError::ResourceMismatch.failure_class(),
            GrantContextFailureClass::Resource
        );
        assert_eq!(
            GrantContextError::DevelopmentAssertion.failure_class(),
            GrantContextFailureClass::DevelopmentAssertion
        );
    }
}
