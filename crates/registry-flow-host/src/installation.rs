// SPDX-License-Identifier: Apache-2.0
//! Operator-owned provider exports, credentials and delivery routes. Only the
//! digest, logical destination and operation policy enter the execution plan.

mod check;
#[cfg(test)]
pub(crate) use check::read_bytes;
pub(crate) use check::{read, Checked};
mod fit;
pub use fit::check_files;
pub(crate) mod selectors;
pub mod target;

#[cfg(test)]
mod selector_tests;

use registry_flow::{Binding, Error, Kind, Result};
use registry_flow_core::{Activity, FlowProvider, Protection};
use registry_platform_config as cfg;
use registry_platform_yaml::{BoundedU32, Diagnostic, Digest, ExternalId, LocalId, Url};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const ENVELOPE: cfg::RuntimeEnvelope = cfg::RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/flow/installation/v1alpha1",
    kind: "FlowInstallation",
};

pub const ENVELOPE_V2: cfg::RuntimeEnvelope = cfg::RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/flow/installation/v1alpha2",
    kind: "FlowInstallation",
};

const MAXIMUM_EXTERNAL_TIMEOUT_MS: u32 = 10_000;

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Installation {
    pub capability_version: Option<BoundedU32<2, 2>>,
    pub work_limits: Option<WorkLimits>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub allow_local_scripts: Option<bool>,
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub schedules: BTreeMap<LocalId, ScheduleGrant>,
    pub secret_providers: cfg::SecretProvidersConfig,
    pub providers: BTreeMap<LocalId, Provider>,
    pub hooks: BTreeMap<LocalId, Hook>,
    pub permit: Option<Permit>,
    pub documents: Option<Documents>,
    pub publication: Option<Publication>,
    /// The connections as the file states them, to compare two installations.
    #[serde(skip)]
    pub(crate) connections: serde_json::Value,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScheduleGrant {
    pub state: registry_flow::schedule::State,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WorkLimits {
    pub rows: BoundedU32<1, 100000>,
    pub predicates: BoundedU32<1, 1000000>,
    pub tables: BoundedU32<1, 100000>,
    pub bytes: BoundedU32<1, 67108864>,
}
impl WorkLimits {
    pub(crate) fn budget(&self) -> registry_flow_core::Work {
        registry_flow_core::Work {
            rows: self.rows.get().into(),
            predicates: self.predicates.get().into(),
            tables: self.tables.get().into(),
            bytes: self.bytes.get().into(),
        }
    }
}
#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Provider {
    pub provider: ExternalId,
    pub contract_ref: cfg::SecretReference,
    pub expected_digest: Digest,
    /// Use HTTPS for product calls or HTTP on numeric loopback. Omit credentials,
    /// query strings and fragments. Where available, Evidence and Adapter require
    /// HTTPS in production, Functions require a local gateway and external reads
    /// and direct HTTP have separate network policies.
    pub endpoint: Option<Url>,
    pub audience: Option<ExternalId>,
    #[serde(default, deserialize_with = "operations")]
    pub operations: BTreeMap<LocalId, Grant>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Grant {
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub(crate) variants: Option<Vec<crate::components::Variant>>,
    pub role: LocalId,
    pub profile: LocalId,
    /// A bearer token that somebody else renews behind this reference.
    pub token_ref: Option<cfg::SecretReference>,
    /// The client with which the host itself asks for its tokens.
    pub private_key_jwt: Option<PrivateKeyJwtClient>,
    pub attempt_timeout_milliseconds: BoundedU32<1, 60000>,
    /// Optional per-run ceiling, never a promise of service capacity.
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub maximum_concurrent: Option<BoundedU32<1, 256>>,
    /// May report an unresolved direct write. Never used for dispatch.
    #[serde(default, deserialize_with = "crate::evidence::present")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub reconciliation_role: Option<LocalId>,
}

/// The client of Flow at the sign-in service. The host proves with its key who
/// it is, and renews its token before the old one ends.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrivateKeyJwtClient {
    /// Use HTTPS, or HTTP on loopback in development.
    pub token_endpoint: Url,
    pub client_id_ref: cfg::SecretReference,
    /// A private JSON Web Key with a key identifier.
    pub client_assertion_key_ref: cfg::SecretReference,
    /// The issuer identifier of the sign-in service, exactly as it publishes it.
    pub client_assertion_audience: ExternalId,
    /// The resource that the token is for, as an absolute URI.
    pub resource: Option<String>,
    pub scopes: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Hook {
    pub provider: LocalId,
    pub source: ExternalId,
    pub event_type: ExternalId,
    pub schema: ExternalId,
    pub replay_seconds: BoundedU32<1, 31536000>,
    pub object_type: LocalId,
    pub action_id: Option<LocalId>,
    #[cfg_attr(feature = "schema", schemars(!default, with = "Option<LocalId>"))]
    #[serde(default, deserialize_with = "selectors::predecessor_field")]
    pub predecessor_field: Option<ExternalId>,
    pub hmac_sha256_key_ref: cfg::SecretReference,
    pub previous_hmac_sha256_key_ref: Option<cfg::SecretReference>,
    pub projection: BTreeMap<ExternalId, ExternalId>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Permit {
    pub producer_id: LocalId,
    pub source: LocalId,
    pub record_type: LocalId,
    pub record_route: LocalId,
    pub policy: Policy,
    /// Each office is independently pinned. Omit this map when only
    /// the officer's decision is installed.
    pub answers: Option<BTreeMap<LocalId, Policy>>,
    pub initiator_issuer: Url,
    pub initiator_claim: LocalId,
}

/// Owner identities and resources for certificate intake. The approved
/// directory is resolved from the same protected source on every attempt.
#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Documents {
    pub producer_id: LocalId,
    pub source: LocalId,
    pub office_policy: Policy,
    pub render_package_digest: Digest,
    pub document_policy: Policy,
    pub custodian: ExternalId,
    pub contacts_ref: cfg::SecretReference,
    pub contacts_digest: Digest,
    pub budget_seconds: BoundedU32<1, 3600>,
}

/// A selector identifies a reviewed recipient and contact, never an address.
#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReaderBinding {
    pub recipient: ExternalId,
    /// Where the recipient signs in. A Document Store that verifies call
    /// contexts gives no access without it.
    pub recipient_sign_in_issuer: Option<Url>,
    pub contact: ExternalId,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Publication {
    pub render_package_digest: Digest,
    pub document_policy: Policy,
    pub custodian: ExternalId,
    pub contacts_ref: cfg::SecretReference,
    pub contacts_digest: Digest,
    pub budget_seconds: BoundedU32<1, 3600>,
    pub readers: BTreeMap<LocalId, ReaderBinding>,
}

fn operations<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<LocalId, Grant>, D::Error> {
    let configured = BTreeMap::deserialize(deserializer)?;
    if configured.is_empty() {
        return Err(serde::de::Error::custom(
            "omit operations for a source-only provider",
        ));
    }
    Ok(configured)
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: LocalId,
    pub version: ExternalId,
    pub digest: Digest,
}

impl Policy {
    pub(crate) fn binding(&self) -> Result<registry_review_protocol::PolicyBinding> {
        Ok(registry_review_protocol::PolicyBinding {
            id: self.id.to_string(),
            version: self.version.to_string(),
            digest: registry_review_protocol::ContentDigest::parse(self.digest.as_str())
                .map_err(crate::invalid_review)?,
        })
    }
}

/// Verify the installed export before interpreting its operations. Approval
/// covers the original bytes, so formatting changes also require review.
pub fn decode_export(bytes: &[u8], identity: &str, digest: &str) -> Result<FlowProvider> {
    if cfg::sha256_uri(bytes) != digest {
        return Err(Error::Incompatible);
    }
    registry_flow_core::verify_provider(bytes, identity, digest)
        .map_err(|_private_provider_diagnostics| Error::Invalid)
}

impl Installation {
    pub fn binding(&self, operation: &str, installed_bytes: &[u8]) -> Result<Binding> {
        let (alias, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        let provider = self
            .providers
            .get(&LocalId::new(alias).map_err(|_invalid_provider_id| Error::Invalid)?)
            .ok_or(Error::Incompatible)?;
        let export = decode_export(
            installed_bytes,
            provider.provider.as_str(),
            provider.expected_digest.as_str(),
        )?;
        self.version(&export)?;
        provider.binding(name, &export)
    }

    /// An earlier installation keeps its own people and lists. When one of
    /// them does not say where a person signs in, the active installation can.
    /// That is how an operator lets a run go on that waits for this setting.
    pub(crate) fn follow_sign_in_issuers(&mut self, active: &Self) {
        for (alias, provider) in &mut self.providers {
            for (name, grant) in &mut provider.operations {
                let Some(current) = active
                    .providers
                    .get(alias)
                    .and_then(|provider| provider.operations.get(name))
                else {
                    continue;
                };
                for variant in grant.variants.iter_mut().flatten() {
                    let same = current
                        .variants
                        .iter()
                        .flatten()
                        .find(|other| other.settings == variant.settings)
                        .and_then(|other| other.delivery.as_ref());
                    if let (Some(own), Some(same)) = (&mut variant.delivery, same) {
                        own.follow(same);
                    }
                }
            }
        }
        let (Some(own), Some(current)) = (&mut self.publication, &active.publication) else {
            return;
        };
        for (name, reader) in &mut own.readers {
            let named = current
                .readers
                .get(name)
                .filter(|other| other.recipient == reader.recipient)
                .and_then(|other| other.recipient_sign_in_issuer.as_ref());
            if reader.recipient_sign_in_issuer.is_none() {
                reader.recipient_sign_in_issuer = named.cloned();
            }
        }
    }
}

impl Installation {
    /// Whether an operation and its provider differ from another installation
    /// in nothing but the credential.
    pub(crate) fn same_connection(&self, other: &Self, alias: &str, name: &str) -> bool {
        let connection = |site: &Self| {
            let mut provider = site.connections.get(alias)?.as_object()?.clone();
            let operations = provider.remove("operations")?;
            let mut grant = operations.get(name)?.as_object()?.clone();
            grant.remove("tokenRef");
            grant.remove("privateKeyJwt");
            Some((provider, grant))
        };
        connection(self).is_some_and(|this| Some(this) == connection(other))
    }
}

impl Provider {
    /// Product clients share the platform credential boundary. Flow further
    /// limits cleartext connections to numeric loopback in either posture.
    pub(crate) fn service_endpoint(&self) -> Result<url::Url> {
        let url = self.endpoint.as_ref().ok_or(Error::Incompatible)?.to_url();
        let base = registry_platform_httputil::ServiceBaseUrl::new(url)
            .map_err(|_invalid_service_endpoint| Error::Denied)?;
        if base.port() == Some(0)
            || (base.scheme() != "https"
                && !matches!(base.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
                && !matches!(base.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback()))
        {
            return Err(Error::Denied);
        }
        Ok(base.as_url().clone())
    }

    pub(crate) fn binding(&self, name: &str, export: &FlowProvider) -> Result<Binding> {
        let grant = self
            .operations
            .get(&LocalId::new(name).map_err(|_invalid_operation_id| Error::Invalid)?)
            .ok_or(Error::Denied)?;
        let variants = export.operations.get(name).ok_or(Error::Incompatible)?;
        let operation = variants.first().ok_or(Error::Incompatible)?;
        grant.check_variants(variants, export.capability_version.is_some())?;
        let external = operation.fixed_read().is_some();
        if variants.iter().any(|op| {
            op.function.as_ref().is_some_and(|pin| {
                pin.handler.as_str() != name
                    || self.provider.as_str() != format!("functions.{}", pin.service)
                    || self.audience.as_ref().is_none_or(|a| {
                        a.as_str() != format!("urn:registry:service:{}:functions", pin.service)
                    })
                    || self.endpoint.is_none()
            })
        }) {
            return Err(Error::Incompatible);
        }
        if external != grant.external()
            || !grant.valid_token()
            || external
                && (self.endpoint.is_none()
                    || grant.attempt_timeout_milliseconds.get() > MAXIMUM_EXTERNAL_TIMEOUT_MS)
        {
            return Err(Error::Incompatible);
        }
        // A single installed operation may expose several selections. The
        // engine's retry policy must be safe for every one of them.
        let recovery = &operation.recovery;
        if variants
            .iter()
            .skip(1)
            .any(|other| !registry_flow_core::recovery::same_recovery(other, operation))
        {
            return Err(Error::Incompatible);
        }
        let kind = match operation.activity {
            Activity::ReadRecord
            | Activity::CheckEvidence
            | Activity::CheckCredentialStatus
            | Activity::AwaitProposal => Kind::Read,
            Activity::CallExternal | Activity::HttpRequest
                if recovery.method == registry_flow_core::Method::Read =>
            {
                Kind::Read
            }
            Activity::RequestDecision => Kind::Review,
            Activity::AskAnOffice => Kind::Answer,
            Activity::RunRegistryAction if operation.exclusive_key.is_some() => Kind::Exclusive,
            Activity::SendMessage | Activity::NotifyASystem => Kind::Notification,
            _ => Kind::Other,
        };
        Ok(Binding {
            destination: self.provider.to_string(),
            audience: self
                .audience
                .as_ref()
                .ok_or(Error::Incompatible)?
                .to_string(),
            role: grant.role.to_string(),
            kind,
            owner_expiry: operation.enforces_expiry,
            maximum_attempts: i16::try_from(recovery.maximum_attempts.get())
                .map_err(|_| Error::Invalid)?,
            retry_delay_seconds: i64::from(recovery.retry_delay_seconds.get()),
            attempt_timeout_milliseconds: u64::from(grant.attempt_timeout_milliseconds.get()),
            recovery_seconds: i64::from(recovery.window_seconds.get()),
            receipt_seconds: i64::from(recovery.evidence_seconds.get()),
            business_uniqueness: recovery.protection == Protection::BusinessKey,
        })
    }
}

impl Installation {
    fn legacy_handlers(&self) -> impl Iterator<Item = &'static str> {
        [
            self.permit.as_ref().map(|_| "permit"),
            self.documents.as_ref().map(|_| "documents"),
            self.publication.as_ref().map(|_| "publication"),
        ]
        .into_iter()
        .flatten()
    }

    pub(crate) fn version(&self, export: &FlowProvider) -> Result<()> {
        if self.capability_version != export.capability_version
            || self.capability_version.is_some() && self.legacy_handlers().next().is_some()
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    // Keep diagnostics on the same service grant check used by catalogue,
    // target export and planning. Only logical, schema-checked keys are named.
    fn approved_providers(
        &self,
        roles: &cfg::service_roles::ServiceRoles,
    ) -> std::result::Result<BTreeMap<String, String>, (Error, String)> {
        let mut trusted = BTreeMap::new();
        let connections = self
            .providers
            .iter()
            .filter_map(|(alias, provider)| {
                let product =
                    registry_flow_core::provider_role_product(provider.provider.as_str())?;
                Some((alias.as_str(), product))
            })
            .collect();
        for (alias, provider) in &self.providers {
            let id = provider.provider.as_str();
            let invalid = || (Error::Incompatible, format!("/providers/{alias}/provider"));
            let product = registry_flow_core::provider_role_product(id).ok_or_else(invalid)?;
            if trusted
                .insert(id.to_owned(), provider.expected_digest.to_string())
                .is_some()
            {
                return Err(invalid());
            }
            for (name, grant) in &provider.operations {
                // Resolve the officer independently, using the same service
                // eligibility as Flow's runtime clients. Scopes stay with the caller.
                if let Some(role) = &grant.reconciliation_role {
                    if !cfg::service_roles::assign_roles(roles, &[role.to_string()]).is_ok_and(
                        |r| {
                            r.actor_kind == cfg::identity_facts::ActorKind::Service
                                && r.profiles.contains_key("flow")
                        },
                    ) {
                        return Err((
                            Error::Incompatible,
                            format!("/providers/{alias}/operations/{name}/reconciliationRole"),
                        ));
                    }
                }
                let denied = |field: &str| {
                    (
                        Error::Denied,
                        format!("/providers/{alias}/operations/{name}/{field}"),
                    )
                };
                let assigned = cfg::service_roles::assign_roles(roles, &[grant.role.to_string()])
                    .map_err(|_no_assigned_role| denied("role"))?;
                if assigned.actor_kind != cfg::identity_facts::ActorKind::Service {
                    return Err(denied("role"));
                }
                let profiles = cfg::service_roles::connection_profiles(
                    roles,
                    &assigned,
                    &connections,
                    alias.as_str(),
                )
                .ok_or_else(|| denied("profile"))?;
                if !profiles.contains(grant.profile.as_str())
                    || (self.capability_version.is_none()
                        && product == "breg"
                        && grant.profile.as_str() == crate::permit::ATTENDANCE
                        && !profiles.contains("permit_readback"))
                {
                    return Err(denied("profile"));
                }
            }
        }
        Ok(trusted)
    }

    /// Only approved choices for authoring. This projection confers no authority.
    /// The operator's original deployment is checked again at installation.
    pub fn catalogue(
        &self,
        roles: &cfg::service_roles::ServiceRoles,
        resolve: impl Fn(&Provider) -> Result<Vec<u8>>,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        self.approved_providers(roles).map_err(|(error, _)| error)?;
        let mut providers = json!({});
        let mut hooks = json!({});
        for (alias, provider) in &self.providers {
            let export = decode_export(
                &resolve(provider)?,
                provider.provider.as_str(),
                provider.expected_digest.as_str(),
            )?;
            self.version(&export)?;
            let mut operations = json!({});
            for (name, grant) in &provider.operations {
                provider.binding(name.as_str(), &export)?;
                let mut available = json!({"role":grant.role.as_str()});
                if let Some(variants) = &grant.variants {
                    available["variants"]=json!(variants.iter().map(|variant| {
                        let op=export.operations[name.as_str()].iter().find(|op|op.settings==variant.settings).ok_or(Error::Incompatible)?;
                        Ok(json!({"contract":op,"installation":variant.kind(),"profile":grant.profile.as_str()}))
                    }).collect::<Result<Vec<_>>>()?);
                }
                operations[name.as_str()] = available;
            }
            providers[alias.as_str()] = json!({"provider":export.provider,
                "expectedDigest":provider.expected_digest.as_str(),"operations":operations});
            for (process, hook) in self.hooks.iter().filter(|(_, h)| &h.provider == alias) {
                let event = export
                    .events
                    .get(hook.event()?)
                    .ok_or(Error::Incompatible)?;
                if !hook
                    .projection
                    .keys()
                    .map(ExternalId::as_str)
                    .eq(event.fields.keys().map(String::as_str))
                {
                    return Err(Error::Incompatible);
                }
                hooks[process.as_str()] = json!({"provider":alias.as_str(),"eventType":hook.event()?,
                    "version":event.version});
            }
        }
        if hooks.as_object().map(|m| m.len()) != Some(self.hooks.len()) {
            return Err(Error::Incompatible);
        }
        Ok(json!({"providers":providers,"hooks":hooks}))
    }

    /// Resolve every checked alias back to its independently identified
    /// provider. A second target with the same shape cannot borrow a grant.
    pub fn validate_plan(
        &self,
        plan: &registry_flow_core::Plan,
        roles: &cfg::service_roles::ServiceRoles,
    ) -> Result<()> {
        self.validate_deployment(plan, roles, false, &mut None)
    }

    /// `diagnostic` names the setting to correct where one is known. The
    /// error alone may also reach HTTP clients.
    pub(crate) fn validate_deployment(
        &self,
        plan: &registry_flow_core::Plan,
        roles: &cfg::service_roles::ServiceRoles,
        prior: bool,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<()> {
        *diagnostic = self.plan_misfit(plan);
        // The file check already explains workLimits without capabilityVersion.
        if diagnostic.is_some() || self.capability_version.is_none() && self.work_limits.is_some() {
            return Err(Error::Incompatible);
        }
        for (alias, provider) in &self.providers {
            let export = &plan.contracts[alias.as_str()];
            self.version(export)?;
            for name in provider.operations.keys() {
                provider.binding(name.as_str(), export)?;
            }
        }
        let trusted = self.approved_providers(roles).map_err(|(error, _)| error)?;
        plan.check_installation(roles, &trusted)
            .map_err(|_no_approved_installation| {
                *diagnostic = self.approval_misfit(plan);
                Error::Denied
            })?;
        *diagnostic = self.hook_misfit(plan);
        if diagnostic.is_some() {
            return Err(Error::Incompatible);
        }
        target::validate(self, plan, roles, prior)
    }
}

impl Hook {
    fn event(&self) -> Result<&str> {
        if self.predecessor_field.is_some() && self.action_id.is_some() {
            return Err(Error::Incompatible);
        }
        let kind = self.event_type.as_str();
        match (self.object_type.as_str(), self.action_id.as_ref()) {
            ("proposal", Some(_)) => kind.strip_prefix("proposal.").ok_or(Error::Incompatible),
            ("proposal", None) | (_, Some(_)) => Err(Error::Incompatible),
            _ => Ok(kind),
        }
    }
}

#[cfg(feature = "schema")]
pub(crate) fn external_keys(schema: &mut schemars::Schema) {
    schema.insert(
        "propertyNames".into(),
        serde_json::json!({"$ref":"#/$defs/ExternalId"}),
    );
}

#[cfg(feature = "schema")]
pub(crate) fn local_keys(schema: &mut schemars::Schema) {
    schema.insert(
        "propertyNames".into(),
        serde_json::json!({"$ref":"#/$defs/LocalId"}),
    );
}

/// Emit the envelope consumed by RuntimeConfigLoader and the typed fields it passes on.
#[cfg(feature = "schema")]
pub fn schema() -> serde_json::Result<Vec<u8>> {
    schema_for(ENVELOPE)
}

#[cfg(feature = "schema")]
pub fn schema_v2() -> serde_json::Result<Vec<u8>> {
    schema_for(ENVELOPE_V2)
}

#[cfg(feature = "schema")]
fn schema_for(envelope: cfg::RuntimeEnvelope) -> serde_json::Result<Vec<u8>> {
    use serde_json::json;
    let mut doc = serde_json::to_value(schemars::schema_for!(Installation))?;
    let mut parts = envelope.api_version.rsplit('/');
    let version = parts.next().unwrap();
    let name = parts.next().expect("installation format name");
    doc["$id"] = json!(format!(
        "https://id.registrystack.org/schemas/flow/{name}/{name}.{version}.schema.json"
    ));
    doc["properties"]["apiVersion"] = json!({"type":"string","const":envelope.api_version});
    doc["properties"]["kind"] = json!({"type":"string","const":envelope.kind});
    doc["required"]
        .as_array_mut()
        .expect("required fields")
        .extend([json!("apiVersion"), json!("kind")]);
    for key in ["providers", "hooks"] {
        doc["properties"][key]["propertyNames"] = json!({"$ref":"#/$defs/LocalId"});
    }
    for (definition, selectors) in [
        ("Variant", ["register", "human", "delivery", "notification"]),
        (
            "RegisterConfig",
            ["read", "action", "collection", "proposal"],
        ),
    ] {
        // The loader permits omitted selectors but refuses explicit nulls.
        // Keep the component reference and any description on each property.
        let schema = &mut doc["$defs"][definition];
        for name in selectors {
            let property = schema["properties"][name]
                .as_object_mut()
                .expect("selector");
            let alternatives = property.remove("anyOf").expect("optional selector");
            let reference = alternatives
                .as_array()
                .expect("selector alternatives")
                .iter()
                .find_map(|branch| branch.get("$ref"))
                .expect("component reference");
            property.insert("$ref".into(), reference.clone());
        }
        schema["oneOf"] = json!(selectors.map(|name| json!({"required":[name]})));
    }
    // An operation signs in with a token or with a client, never with both.
    let grant = &mut doc["$defs"]["Grant"];
    let credentials = json!([{"required":["tokenRef"]},{"required":["privateKeyJwt"]}]);
    if envelope == ENVELOPE {
        grant["oneOf"] = credentials.clone();
    }
    // Derive the optional fields first so schemars registers both definitions.
    // A selected credential must be non-null.
    grant["properties"]["tokenRef"] = json!({"$ref":"#/$defs/SecretReference"});
    grant["properties"]["privateKeyJwt"] = json!({"$ref":"#/$defs/PrivateKeyJwtClient"});
    doc["$defs"]["Provider"]["properties"]["operations"]["minProperties"] = json!(1);
    doc["$defs"]["Provider"]["properties"]["operations"]["propertyNames"] =
        json!({"$ref":"#/$defs/LocalId"});
    doc["$defs"]["Hook"]["properties"]["projection"]["propertyNames"] =
        json!({"$ref":"#/$defs/ExternalId"});
    doc["$defs"]["Publication"]["properties"]["readers"]["propertyNames"] =
        json!({"$ref":"#/$defs/LocalId"});
    doc["$defs"]["Publication"]["properties"]["readers"]["minProperties"] = json!(1);
    doc["$defs"]["Permit"]["properties"]["answers"]["propertyNames"] =
        json!({"$ref":"#/$defs/LocalId"});
    if envelope == ENVELOPE_V2 {
        // Only a legacy installation can select a fixed handler. Version 2
        // selects components under each operation's variants instead.
        let properties = doc["properties"].as_object_mut().unwrap();
        for field in ["permit", "documents", "publication"] {
            properties.remove(field);
        }
        let definitions = doc["$defs"].as_object_mut().unwrap();
        for name in [
            "Permit",
            "Documents",
            "Publication",
            "ReaderBinding",
            "Policy",
        ] {
            definitions.remove(name);
        }
        let mut generator = schemars::SchemaGenerator::default();
        doc["properties"]["schedules"] =
            json!(generator.subschema_for::<BTreeMap<LocalId, ScheduleGrant>>());
        doc["properties"]["schedules"]["propertyNames"] = json!({"$ref":"#/$defs/LocalId"});
        doc["properties"]["schedules"]["maxProperties"] =
            json!(registry_flow_core::target::MAXIMUM_HOOKS);
        doc["properties"]["allowLocalScripts"] = json!({"type":"boolean","default":true});
        doc["$defs"]["Hook"]["properties"]["predecessorField"] =
            json!({"$ref":"#/$defs/ExternalId"});
        doc["$defs"]["Settlement"]["enum"]
            .as_array_mut()
            .unwrap()
            .push(json!("changes-requested"));
        doc["$defs"]["HumanOutcome"]["if"] =
            json!({"properties":{"settlement":{"const":"changes-requested"}}});
        doc["$defs"]["HumanOutcome"]["then"] =
            json!({"properties":{"code":{"const":"changes-requested"}}});
        doc["$defs"]["Variant"]["properties"]["directHttp"] =
            json!(generator.subschema_for::<crate::external::direct::Config>());
        doc["$defs"]["Variant"]["properties"]["commands"] =
            json!(generator.subschema_for::<crate::register::commands::Config>());
        doc["$defs"]["Variant"]["properties"]["evidence"] =
            json!(generator.subschema_for::<crate::evidence::Config>());
        doc["$defs"]["Variant"]["properties"]["adapter"] =
            json!(generator.subschema_for::<crate::adapter::Config>());
        doc["$defs"]["Variant"]["properties"]["function"] =
            json!(generator.subschema_for::<crate::function::Config>());
        doc["$defs"]["Variant"]["properties"]["external"] =
            json!(generator.subschema_for::<crate::external::Config>());
        doc["$defs"]
            .as_object_mut()
            .unwrap()
            .extend(generator.take_definitions(false));
        doc["$defs"]["Variant"]["oneOf"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"required":["external"]}),
                json!({"required":["function"]}),
                json!({"required":["directHttp"]}),
                json!({"required":["adapter"]}),
                json!({"required":["commands"]}),
                json!({"required":["evidence"]}),
            ]);
        doc["required"]
            .as_array_mut()
            .unwrap()
            .push(json!("capabilityVersion"));
        doc["properties"]["capabilityVersion"] = json!({"const":2,"type":"integer"});
        let grant = &mut doc["$defs"]["Grant"];
        grant["properties"]["maximumConcurrent"] =
            json!({"type":"integer","minimum":1,"maximum":256});
        grant["properties"]["reconciliationRole"] = json!({"$ref":"#/$defs/LocalId"});
        grant["required"]
            .as_array_mut()
            .unwrap()
            .push(json!("variants"));
        grant["properties"]["variants"]["type"] = json!("array");
        grant["if"] = json!({"properties":{"variants":{"contains":{"required":["external"]}}}});
        grant["not"] = json!({"required":["tokenRef","privateKeyJwt"]});
        grant["then"] = json!({"not":{"anyOf":credentials},
            "properties":{"variants":{"items":{"required":["external"]}},
            "attemptTimeoutMilliseconds":{"maximum":MAXIMUM_EXTERNAL_TIMEOUT_MS}}});
        grant["else"] = json!({
            "if":{"properties":{"variants":{"contains":{"required":["directHttp"]}}}},
            "then":{"properties":{"variants":{"items":{"required":["directHttp"]}}},
                "if":{"anyOf":credentials},
                "then":{"properties":{"variants":{"items":{"properties":{"directHttp":{"properties":{"authentication":{"const":"bearer"}}}}}}}},
                "else":{"properties":{"variants":{"items":{"properties":{"directHttp":{"properties":{"authentication":{"const":"none"}}}}}}}}},
            "else":{"anyOf":credentials}
        });
        component_schemas(&mut doc["$defs"]);
    }
    let mut bytes = serde_json::to_vec_pretty(&doc)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(feature = "schema")]
fn component_schemas(defs: &mut serde_json::Value) {
    use serde_json::{json, Value};

    // Schemars keeps the key type's pattern on these maps. Reference the
    // original type as well so each key has the reader's full length bounds.
    let identifiers = ["LocalId", "ExternalId"].map(|id| {
        let pattern = defs[id]["pattern"].as_str().unwrap().to_owned();
        (pattern, json!({"$ref":format!("#/$defs/{id}")}))
    });
    let type_maps = |config: &mut Value| {
        for field in config["properties"].as_object_mut().unwrap().values_mut() {
            if let Some((_, schema)) = identifiers
                .iter()
                .find(|(pattern, _)| field["patternProperties"].get(pattern).is_some())
            {
                field["propertyNames"] = schema.clone();
            }
        }
    };
    for owner in [
        "HumanConfig",
        "EvidenceRead",
        "RegisterRead",
        "RegisterAction",
        "RegisterApproval",
        "RegisterCollection",
    ] {
        type_maps(&mut defs[owner]);
    }
    for owner in [
        "DeliveryConfig",
        "RegisterCollectionRequest",
        "RegisterProposalRequest",
    ] {
        for choice in defs[owner]["oneOf"].as_array_mut().unwrap() {
            type_maps(choice);
        }
    }
    // Grants are keyed by the matching operation's input field names.
    defs["DirectHttp"]["properties"]["files"]["propertyNames"] =
        json!({"$ref":"#/$defs/ExternalId"});
    // Settings name the provider's exported members, including camelCase keys.
    defs["Variant"]["properties"]["settings"]["propertyNames"] =
        json!({"$ref":"#/$defs/ExternalId"});
}
