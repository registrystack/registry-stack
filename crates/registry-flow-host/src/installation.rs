// SPDX-License-Identifier: Apache-2.0
//! Operator-owned provider exports, credentials and delivery routes. Only the
//! digest, logical destination and operation policy enter the execution plan.

use registry_flow::{Binding, Error, Kind, Result};
use registry_flow_core::{Activity, FlowProvider, Protection, PROVIDER_FORMAT};
use registry_platform_config as cfg;
use registry_platform_yaml::{BoundedU32, Digest, Expect, ExternalId, LocalId, Reader, Url};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const ENVELOPE: cfg::RuntimeEnvelope = cfg::RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/flow/installation/v1alpha1",
    kind: "FlowInstallation",
};

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Installation {
    pub secret_providers: cfg::SecretProvidersConfig,
    pub providers: BTreeMap<LocalId, Provider>,
    pub hooks: BTreeMap<LocalId, Hook>,
    pub permit: Option<Permit>,
    pub documents: Option<Documents>,
    pub publication: Option<Publication>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Provider {
    pub provider: ExternalId,
    pub contract_ref: cfg::SecretReference,
    pub expected_digest: Digest,
    pub endpoint: Option<Url>,
    pub audience: Option<ExternalId>,
    #[serde(default, deserialize_with = "operations")]
    pub operations: BTreeMap<LocalId, Grant>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Grant {
    pub role: LocalId,
    pub profile: LocalId,
    pub token_ref: cfg::SecretReference,
    pub attempt_timeout_milliseconds: BoundedU32<1, 60000>,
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
#[serde(deny_unknown_fields)]
pub struct ReaderBinding {
    pub recipient: ExternalId,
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
                .map_err(|_| Error::Invalid)?,
        })
    }
}

/// Verify the installed export before interpreting its operations. Approval
/// covers the original bytes, so formatting changes also require review.
pub fn decode_export(bytes: &[u8], identity: &str, digest: &str) -> Result<FlowProvider> {
    if cfg::sha256_uri(bytes) != digest {
        return Err(Error::Incompatible);
    }
    let export = Reader::new("provider.json")
        .with_hook(&mut cfg::AuthoredExpressions)
        .decode::<FlowProvider>(bytes, &Expect::one(&PROVIDER_FORMAT))
        .map_err(|_| Error::Invalid)?
        .value;
    if export.provider != identity || export.version.is_empty() {
        return Err(Error::Incompatible);
    }
    Ok(export)
}

impl Installation {
    pub fn binding(&self, operation: &str, installed_bytes: &[u8]) -> Result<Binding> {
        let (alias, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        let provider = self
            .providers
            .get(&LocalId::new(alias).map_err(|_| Error::Invalid)?)
            .ok_or(Error::Incompatible)?;
        let export = decode_export(
            installed_bytes,
            provider.provider.as_str(),
            provider.expected_digest.as_str(),
        )?;
        provider.binding(name, &export)
    }
}

impl Provider {
    pub(crate) fn binding(&self, name: &str, export: &FlowProvider) -> Result<Binding> {
        let grant = self
            .operations
            .get(&LocalId::new(name).map_err(|_| Error::Invalid)?)
            .ok_or(Error::Denied)?;
        let variants = export.operations.get(name).ok_or(Error::Incompatible)?;
        let operation = variants.first().ok_or(Error::Incompatible)?;
        // A single installed operation may expose several selections. The
        // engine's retry policy must be safe for every one of them.
        let recovery = &operation.recovery;
        if variants.iter().skip(1).any(|other| {
            other.activity != operation.activity
                || other.exclusive_key != operation.exclusive_key
                || other.enforces_expiry != operation.enforces_expiry
                || other.recovery.method != recovery.method
                || other.recovery.protection != recovery.protection
                || other.recovery.maximum_attempts != recovery.maximum_attempts
                || other.recovery.retry_delay_seconds != recovery.retry_delay_seconds
                || other.recovery.window_seconds != recovery.window_seconds
                || other.recovery.evidence_seconds != recovery.evidence_seconds
        }) {
            return Err(Error::Incompatible);
        }
        let kind = match operation.activity {
            Activity::ReadRecord => Kind::Read,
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
    fn approved_providers(
        &self,
        roles: &cfg::service_roles::ServiceRoles,
    ) -> Result<BTreeMap<String, String>> {
        let mut trusted = BTreeMap::new();
        for (alias, provider) in &self.providers {
            let id = provider.provider.as_str();
            let (product, _) = id.split_once('.').ok_or(Error::Incompatible)?;
            if trusted
                .insert(id.to_owned(), provider.expected_digest.to_string())
                .is_some()
            {
                return Err(Error::Incompatible);
            }
            for grant in provider.operations.values() {
                let roles = cfg::service_roles::assign_roles(roles, &[grant.role.to_string()])
                    .map_err(|_| Error::Denied)?;
                let profiles = roles
                    .profiles
                    .get(product)
                    .or_else(|| roles.profiles.get(alias.as_str()))
                    .ok_or(Error::Denied)?;
                if roles.actor_kind != cfg::identity_facts::ActorKind::Service
                    || !profiles.contains(grant.profile.as_str())
                    || (product == "breg"
                        && grant.profile.as_str() == "permit_review_attendance"
                        && !profiles.contains("permit_readback"))
                {
                    return Err(Error::Denied);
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
        self.approved_providers(roles)?;
        let mut providers = json!({});
        let mut hooks = json!({});
        for (alias, provider) in &self.providers {
            let export = decode_export(
                &resolve(provider)?,
                provider.provider.as_str(),
                provider.expected_digest.as_str(),
            )?;
            let mut operations = json!({});
            for (name, grant) in &provider.operations {
                provider.binding(name.as_str(), &export)?;
                operations[name.as_str()] = json!({"role":grant.role.as_str()});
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
        if self.providers.len() != plan.contracts.len()
            || self.providers.iter().any(|(alias, provider)| {
                plan.contracts
                    .get(alias.as_str())
                    .is_none_or(|p| p.provider != provider.provider.as_str())
            })
        {
            return Err(Error::Incompatible);
        }
        let trusted = self.approved_providers(roles)?;
        plan.check_installation(roles, &trusted)
            .map_err(|_| Error::Denied)?;
        for (trigger, source) in &self.hooks {
            let process = plan
                .processes
                .get(trigger.as_str())
                .ok_or(Error::Incompatible)?;
            let start = &process.steps[&process.start];
            let (alias, event) = start.reference.split_once('.').ok_or(Error::Incompatible)?;
            if start.kind != registry_flow_core::Kind::Event
                || alias != source.provider.as_str()
                || source.event()? != event
                || !source
                    .projection
                    .keys()
                    .map(ExternalId::as_str)
                    .eq(process.input.keys().map(String::as_str))
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(())
    }
}

impl Hook {
    fn event(&self) -> Result<&str> {
        let kind = self.event_type.as_str();
        match (self.object_type.as_str(), self.action_id.as_ref()) {
            ("proposal", Some(_)) => kind.strip_prefix("proposal.").ok_or(Error::Incompatible),
            ("proposal", None) | (_, Some(_)) => Err(Error::Incompatible),
            _ => Ok(kind),
        }
    }
}

/// Emit the envelope consumed by RuntimeConfigLoader and the typed fields it passes on.
#[cfg(feature = "schema")]
pub fn schema() -> serde_json::Result<Vec<u8>> {
    use serde_json::json;
    let mut doc = serde_json::to_value(schemars::schema_for!(Installation))?;
    doc["$id"] = json!(
        "https://id.registrystack.org/schemas/flow/installation/installation.v1alpha1.schema.json"
    );
    doc["properties"]["apiVersion"] = json!({"type":"string","const":ENVELOPE.api_version});
    doc["properties"]["kind"] = json!({"type":"string","const":ENVELOPE.kind});
    doc["required"]
        .as_array_mut()
        .expect("required fields")
        .extend([json!("apiVersion"), json!("kind")]);
    for key in ["providers", "hooks"] {
        doc["properties"][key]["propertyNames"] = json!({"$ref":"#/$defs/LocalId"});
    }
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
    let mut bytes = serde_json::to_vec_pretty(&doc)?;
    bytes.push(b'\n');
    Ok(bytes)
}
