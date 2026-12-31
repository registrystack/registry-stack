//! Roles authored in the service file and resolved against product identity facts.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read as _,
    path::Path,
};

use registry_platform_yaml::{
    escape_pointer_segment, ApiVersion, Diagnostic, Document, EnvelopeRule, Expect, FormatSpec,
    LocalId, NodeValue, Reader, RemovedKey, Report, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity_facts::{self, ActorKind, ClaimType, IdentityFacts, ACTOR_KIND_CLAIM};

pub const API_VERSION: &str = "id.registrystack.org/formats/rstack/service/v1alpha1";
pub const KIND: &str = "RStackService";

pub const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/products/scheduling",
            replacement: "Use products.booking and the booking.yaml project file.",
        },
        RemovedKey {
            pointer: "/products/messaging",
            replacement: "Use products.notifications and the notifications.yaml project file.",
        },
        RemovedKey {
            pointer: "/products/render",
            replacement: "Use products.documentGeneration and the document-generation.yaml project file.",
        },
        RemovedKey {
            pointer: "/products/coordinator",
            replacement: "Coordinator is retired. Remove this product from the service.",
        },
        RemovedKey {
            pointer: "/functions/*/callers/coordinator",
            replacement: "Coordinator is retired. Remove this caller. Remove the function if it has no other callers.",
        },
    ],
};

pub type ServiceRoles = BTreeMap<String, ServiceRole>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", schemars(extend("anyOf" = [
    {"properties": {"actorKind": {"const": "human"}}},
    {"required": ["accessProfiles"]}
])))]
pub struct ServiceRole {
    pub actor_kind: ActorKind,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "identity_facts::set"
    )]
    pub claims: Vec<String>,
    #[cfg_attr(feature = "schema", schemars(schema_with = "access_profiles_schema"))]
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "identity_facts::sets_by_name"
    )]
    pub access_profiles: BTreeMap<String, Vec<String>>,
}

#[cfg(feature = "schema")]
pub(crate) fn access_profiles_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "minProperties": 1,
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": {
            "type": "array",
            "minItems": 1,
            "uniqueItems": true,
            "items": generator.subschema_for::<LocalId>(),
        },
    })
}

#[derive(Debug, thiserror::Error)]
pub enum ReadRolesError {
    #[error("cannot read the service file")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(#[from] Report),
}

pub fn read_service_roles(path: &Path) -> Result<ServiceRoles, ReadRolesError> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(decode_service_roles(&path.to_string_lossy(), &bytes)?)
}

/// Check the service envelope and decode its roles. The service compiler owns
/// the rest of the document and can use [`roles_from_document`] directly.
pub fn decode_service_roles(file: &str, bytes: &[u8]) -> Result<ServiceRoles, Report> {
    Ok(decode_role_document(file, bytes)?.roles)
}

/// Read a service's roles and retain the source of role references.
pub fn decode_role_document(file: &str, bytes: &[u8]) -> Result<RoleDocument, Report> {
    let mut hook = crate::AuthoredExpressions;
    let document = Reader::new(file)
        .with_hook(&mut hook)
        .read(bytes, &Expect::one(&FORMAT))?;
    document.decode::<ServiceRoleEnvelope>()?;
    RoleDocument::from_document(document)
}

// The role reader checks root membership. The service compiler owns the
// types and semantics of inventory members.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRoleEnvelope {
    #[serde(default, rename = "service")]
    _service: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "products")]
    _products: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "ui")]
    _ui: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "functions")]
    _functions: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "connections")]
    _connections: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "store")]
    _store: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "session")]
    _session: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "roles")]
    _roles: Option<serde::de::IgnoredAny>,
}

pub struct RoleDocument {
    pub roles: ServiceRoles,
    document: Document,
}

impl RoleDocument {
    /// Validate roles after the caller has checked the service envelope and root members.
    pub fn from_document(document: Document) -> Result<Self, Report> {
        let roles = roles_from_document(&document)?;
        Ok(Self { roles, document })
    }

    /// A role with no product permissions must have a page caller. The
    /// checked Flow plans supply the names that are not in service.yaml.
    pub fn validate_page_role_uses(&self, flow_roles: &BTreeSet<&str>) -> Result<(), Report> {
        check_page_roles(&self.document, &self.roles, flow_roles)
    }

    /// The product, and its label, whose only project a role names by its ID
    /// `key`. A role names that project by its product.
    pub(crate) fn product_of_only_project(
        &self,
        key: &str,
    ) -> Option<(&'static str, &'static str)> {
        ROLE_PROJECTS
            .into_iter()
            .find(|(kind, _)| *kind != key && project_ids(&self.document, kind) == [key])
    }

    /// Whether a role can use `key` for a system outside the service. Only the
    /// Flow projects know the names of their connections, so with one of them
    /// any name can be meant here. The service check compares the names.
    fn may_be_outside(&self, key: &str) -> bool {
        key == OUTSIDE_SYSTEM || !project_ids(&self.document, "flow").is_empty()
    }

    /// Validate every product reference and check profiles wherever facts are supplied.
    /// Assigned roles also require facts for each product they reference.
    pub fn validate_references(
        &self,
        assigned: &BTreeSet<&str>,
        has_profile: impl Fn(&str, &str) -> Option<bool>,
    ) -> Result<(), Report> {
        self.validate_instance_references(assigned, has_profile, |_| false)
    }

    /// Resolve instance names first. If a reference is missing, distinguish a
    /// product supplied under other names from one absent from this deployment.
    pub fn validate_instance_references(
        &self,
        assigned: &BTreeSet<&str>,
        has_profile: impl Fn(&str, &str) -> Option<bool>,
        has_product_facts: impl Fn(&str) -> bool,
    ) -> Result<(), Report> {
        self.validate_references_by_actor(
            assigned,
            |_, product, profile| has_profile(product, profile),
            |_, product| has_product_facts(product),
        )
    }

    /// A page can supply facts for people without describing the profiles
    /// that a service client holds on the same product.
    pub fn validate_references_by_actor(
        &self,
        assigned: &BTreeSet<&str>,
        has_profile: impl Fn(ActorKind, &str, &str) -> Option<bool>,
        has_product_facts: impl Fn(ActorKind, &str) -> bool,
    ) -> Result<(), Report> {
        self.validate_references_with_actions(
            assigned,
            has_profile,
            has_product_facts,
            "Supply identity facts for this product or change the role in service.yaml.",
            "Use a recognized product or supply its identity facts to the hosted check.",
        )
    }

    /// Apply the same role validation with remedies for a development plan.
    pub fn validate_development_references(
        &self,
        assigned: &BTreeSet<&str>,
        has_profile: impl Fn(&str, &str) -> Option<bool>,
    ) -> Result<(), Report> {
        self.validate_references_with_actions(
            assigned,
            |_, product, profile| has_profile(product, profile),
            |_, _| false,
            if self.document.span_of("/products").is_some() {
                "List this product in service.yaml if supported, or change the role in service.yaml."
            } else {
                "List this product in dev.yaml if supported, or change the role in service.yaml."
            },
            "Use a recognized product key in service.yaml or remove this reference.",
        )
    }

    fn validate_references_with_actions(
        &self,
        assigned: &BTreeSet<&str>,
        has_profile: impl Fn(ActorKind, &str, &str) -> Option<bool>,
        has_product_facts: impl Fn(ActorKind, &str) -> bool,
        missing_facts_action: &str,
        unknown_product_action: &str,
    ) -> Result<(), Report> {
        let mut findings = Vec::new();
        for (role_id, role) in &self.roles {
            for (product, profiles) in &role.access_profiles {
                let named_by_product = self.product_of_only_project(product).map(|(kind, label)| {
                    (
                        format!("Role {role_id} uses the project ID {product}, and {product} is the only {label} project of this service."),
                        format!("In service.yaml, under accessProfiles of role {role_id}, replace {product} with {kind}. A role uses project IDs only when the service has several projects of a product."),
                    )
                });
                let Some((code, message, action)) =
                    profiles
                        .iter()
                        .find_map(|profile| match (has_profile(role.actor_kind, product, profile), &named_by_product) {
                            (None, Some((message, action))) => Some((
                                "identity.deployment.unknown-product",
                                message.as_str(),
                                action.as_str(),
                            )),
                            (None, _) if has_product_facts(role.actor_kind, product) => Some((
                                "identity.deployment.unknown-product",
                                "The role names a product with several instances.",
                                "Use the instance name declared under audiences in the deployment file.",
                            )),
                            (None, _) if assigned.contains(role_id.as_str()) => Some((
                                "identity.deployment.unknown-product",
                                "The role names a product with no identity facts.",
                                missing_facts_action,
                            )),
                            (None, _) if !known_role_product(product) && !self.may_be_outside(product) => Some((
                                "identity.deployment.unknown-product",
                                "The role names an unknown product.",
                                unknown_product_action,
                            )),
                            (Some(false), _) => Some((
                                "identity.deployment.unknown-profile",
                                "The product declares no identity facts for this access profile.",
                                "Use a profile declared in the product's identity facts.",
                            )),
                            _ => None,
                        })
                else {
                    continue;
                };
                let pointer = format!(
                    "/roles/{}/accessProfiles/{}",
                    escape_pointer_segment(role_id),
                    escape_pointer_segment(product),
                );
                findings.push(self.document.diagnostic_at_key(
                    Severity::Error,
                    code,
                    &pointer,
                    message,
                    action,
                ));
            }
        }
        if findings.is_empty() {
            Ok(())
        } else {
            Err(self.document.report_with(findings))
        }
    }
}

/// Native service role products remain known when a check loads only some facts.
/// A supplied facts document can also identify an external product.
pub(crate) fn known_role_product(product: &str) -> bool {
    matches!(
        product,
        "adapter"
            | "breg"
            | "breg-mcp"
            | "casework"
            | "discovery"
            | "documents"
            | "evidence"
            | "flow"
            | "notifications"
            | "document-generation"
            | "booking"
    )
}

/// Validate the roles section of a service document read by a caller.
pub fn roles_from_document(document: &Document) -> Result<ServiceRoles, Report> {
    if document.root().get("roles").is_none() {
        return Err(document.report_with([document.diagnostic_at_key(
            Severity::Error,
            "config.missing-key",
            "/roles",
            "The service file is missing its roles section.",
            "Declare the roles under roles in service.yaml.",
        )]));
    }
    let roles: ServiceRoles = document.decode_at("/roles")?;
    let invalid = |field: &str, message: &str, remedy: &str| {
        document.report_with([document.diagnostic_at_value(
            Severity::Error,
            "rstack.service.invalid-roles",
            field,
            message,
            remedy,
        )])
    };
    if roles.is_empty() {
        return Err(invalid(
            "/roles",
            "The service has no roles.",
            "Declare at least one role.",
        ));
    }
    for (id, role) in &roles {
        let field = format!(
            "/roles/{}",
            registry_platform_yaml::escape_pointer_segment(id)
        );
        if LocalId::new(id).is_err() {
            return Err(invalid(
                &field,
                "The role id is invalid.",
                "Use a lowercase local identifier.",
            ));
        }
        if role.claims.iter().any(|name| !holder_claim_name(name)) {
            return Err(invalid(
                &format!("{field}/claims"),
                "Role claim names must be holder claims.",
                "List holder claim names. Actor kind, scopes and purpose are derived.",
            ));
        }
        if (role.access_profiles.is_empty()
            && (role.actor_kind != ActorKind::Human
                || document
                    .root()
                    .pointer(&format!("{field}/accessProfiles"))
                    .is_some()))
            || role.access_profiles.iter().any(|(product, profiles)| {
                LocalId::new(product).is_err()
                    || profiles.is_empty()
                    || profiles
                        .iter()
                        .any(|profile| LocalId::new(profile).is_err())
            })
        {
            return Err(invalid(
                &format!("{field}/accessProfiles"),
                "List product permissions under accessProfiles. Only a human role used by a page can omit it.",
                "Use local identifiers for products and profiles.",
            ));
        }
    }
    if project_ids(document, "flow").is_empty() {
        check_page_roles(document, &roles, &BTreeSet::new())?;
    }
    let unnamed = unnamed_projects(document, &roles);
    if unnamed.is_empty() {
        Ok(roles)
    } else {
        Err(document.report_with(unnamed))
    }
}

fn check_page_roles(
    document: &Document,
    roles: &ServiceRoles,
    flow_roles: &BTreeSet<&str>,
) -> Result<(), Report> {
    if roles.values().all(|role| !role.access_profiles.is_empty()) {
        return Ok(());
    }
    let service = document.to_json_value();
    let functions: BTreeSet<_> = service["functions"]
        .as_object()
        .into_iter()
        .flat_map(|entries| entries.values())
        .filter_map(|entry| entry["callers"]["page"]["roles"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut findings = Vec::new();
    for (id, role) in roles {
        if role.access_profiles.is_empty()
            && !functions.contains(id.as_str())
            && !flow_roles.contains(id.as_str())
        {
            findings.push(document.diagnostic_at_key(
                Severity::Error,
                "rstack.service.unused-role",
                &format!("/roles/{}", escape_pointer_segment(id)),
                "Nothing uses this role.",
                "Name it in a page caller, give it an access profile, or remove it.",
            ));
        }
    }
    if findings.is_empty() {
        Ok(())
    } else {
        Err(document.report_with(findings))
    }
}

/// Every role that says only a product name while the service has several
/// projects of that product.
fn unnamed_projects(document: &Document, roles: &ServiceRoles) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for (kind, label) in ROLE_PROJECTS {
        let projects = project_ids(document, kind);
        if projects.len() < 2 || projects.contains(&kind) {
            continue;
        }
        let ids = projects.join(", ");
        for (id, role) in roles {
            if role.access_profiles.contains_key(kind) {
                findings.push(document.diagnostic_at_key(
                    Severity::Error,
                    "rstack.service.role-project",
                    &format!(
                        "/roles/{}/accessProfiles/{kind}",
                        escape_pointer_segment(id)
                    ),
                    &format!("Role {id} uses the key {kind}, and this service has several {label} projects: {ids}. The key does not say which one the role means."),
                    &format!("In service.yaml, under accessProfiles of role {id}, replace {kind} with the ID of each project the role needs: {ids}. This includes the project that {kind} meant when it was the only one."),
                ));
            }
        }
    }
    findings
}

/// The namespace of a Flow contract with a system outside the service. A role
/// can use it, or the name of the connection, for the profile of its calls.
pub(crate) const OUTSIDE_SYSTEM: &str = "partner";

/// The products whose projects a role names: by the product name for the only
/// project, and by project ID for each of several. Every reader of roles
/// refuses the bare product name for several, so that a profile for one
/// register or office never opens another. Flow reads its own profiles under
/// `flow` and is not part of this rule.
const ROLE_PROJECTS: [(&str, &str); 3] = [
    ("breg", "BReg"),
    ("casework", "Casework"),
    ("evidence", "Evidence"),
];

/// The IDs of the projects that the service names for a product.
fn project_ids<'a>(document: &'a Document, product: &str) -> Vec<&'a str> {
    match document
        .root()
        .pointer(&format!("/products/{product}/projects"))
        .map(|projects| &projects.value)
    {
        Some(NodeValue::Mapping(projects)) => {
            projects.iter().map(|entry| entry.key.as_str()).collect()
        }
        _ => Vec::new(),
    }
}

fn holder_claim_name(name: &str) -> bool {
    crate::identity_facts::valid_claim_name(name)
        && !crate::identity_facts::protected_attribute(name)
        && !matches!(
            name,
            ACTOR_KIND_CLAIM | "registry_purpose" | "registry_scopes"
        )
}

#[derive(Debug, PartialEq, Eq)]
pub struct RoleAssignment<'a> {
    pub actor_kind: ActorKind,
    pub claims: BTreeSet<&'a str>,
    pub profiles: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

/// Collect the profile and claim names referenced by a holder's role ids.
pub fn assign_roles<'a>(
    roles: &'a ServiceRoles,
    ids: &[String],
) -> Result<RoleAssignment<'a>, RoleError> {
    let mut assigned = None;
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(RoleError("A role may be assigned only once."));
        }
        let role = roles
            .get(id)
            .ok_or(RoleError("A role is missing from service.yaml."))?;
        let assignment = assigned.get_or_insert_with(|| RoleAssignment {
            actor_kind: role.actor_kind,
            claims: BTreeSet::new(),
            profiles: BTreeMap::new(),
        });
        if assignment.actor_kind != role.actor_kind {
            return Err(RoleError("A holder's roles must agree on actorKind."));
        }
        assignment
            .claims
            .extend(role.claims.iter().map(String::as_str));
        for (product, profiles) in &role.access_profiles {
            assignment
                .profiles
                .entry(product)
                .or_default()
                .extend(profiles.iter().map(String::as_str));
        }
    }
    assigned.ok_or(RoleError("Assign at least one role from service.yaml."))
}

/// The profiles that `assigned` holds for the product behind the connection
/// `alias`. `connections` gives the product of every connection by its alias.
///
/// A role names the only project of a product by the product, and each of
/// several by its ID, which is then also the alias. So once a role names one
/// connection of a product by its ID, the product name covers no other. A
/// product without several projects goes by either name, and so does a system
/// outside the service.
pub fn connection_profiles<'r, 'a>(
    roles: &ServiceRoles,
    assigned: &'r RoleAssignment<'a>,
    connections: &BTreeMap<&str, &str>,
    alias: &str,
) -> Option<&'r BTreeSet<&'a str>> {
    let product = *connections.get(alias)?;
    let by_product = assigned.profiles.get(product);
    if alias == product {
        return by_product;
    }
    // An alias that is the name of another product does not name this one.
    let by_alias = (!known_role_product(alias))
        .then(|| assigned.profiles.get(alias))
        .flatten();
    if by_alias.is_some() {
        return by_alias;
    }
    let several = ROLE_PROJECTS.iter().any(|(kind, _)| *kind == product)
        && connections.iter().any(|(other, kind)| {
            *kind == product
                && (*other == product
                    || !known_role_product(other)
                        && roles
                            .values()
                            .any(|role| role.access_profiles.contains_key(*other)))
        });
    if several {
        None
    } else {
        by_product
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RoleError(&'static str);

#[derive(Debug, PartialEq, Eq)]
pub struct RoleAuthority {
    pub actor_kind: ActorKind,
    pub products: BTreeMap<String, ProductAuthority>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProductAuthority {
    pub profiles: Vec<String>,
    pub scopes: Vec<String>,
    pub purposes: Vec<String>,
    pub claims: BTreeMap<String, Value>,
}

/// Resolve one holder of direct tokens. The caller supplies facts produced by
/// the owning product for the issuer and audience in use. Holder claims are
/// projected only to products that declare them. A hosted exchange profile
/// has a different issuance path and cannot be resolved as a direct token.
pub fn derive_roles<'a>(
    roles: &ServiceRoles,
    ids: &[String],
    client: &str,
    claims: &BTreeMap<String, Value>,
    facts: impl Fn(&str) -> Option<&'a IdentityFacts>,
) -> Result<RoleAuthority, RoleError> {
    derive_roles_with_purposes(roles, ids, client, claims, facts, |_| None)
}

/// Resolve roles when the holder chooses a purpose from one product's facts.
pub fn derive_roles_with_purposes<'a>(
    roles: &ServiceRoles,
    ids: &[String],
    client: &str,
    claims: &BTreeMap<String, Value>,
    facts: impl Fn(&str) -> Option<&'a IdentityFacts>,
    purpose: impl Fn(&str) -> Option<&'a str>,
) -> Result<RoleAuthority, RoleError> {
    let assignment = assign_roles(roles, ids)?;
    if !claims
        .keys()
        .all(|claim| assignment.claims.contains(claim.as_str()))
    {
        return Err(RoleError(
            "A holder claim is missing from the assigned roles.",
        ));
    }
    let mut products = BTreeMap::new();
    let mut declared_claims = BTreeSet::new();
    for (product, profiles) in assignment.profiles {
        let facts = facts(product)
            .filter(|facts| facts.product == product)
            .ok_or(RoleError("A role's product has no identity facts."))?;
        if !facts.allowed_clients.admits(client) {
            return Err(RoleError(
                "The product's identity facts do not admit this client.",
            ));
        }
        let usable_claims = claims
            .iter()
            .filter_map(|(name, value)| {
                facts
                    .claims
                    .get(name)
                    .map(|kind| (name.as_str(), value, kind))
            })
            .map(|(name, value, kind)| {
                if !valid_claim(value, *kind) {
                    return Err(RoleError(
                        "A holder claim has the wrong type for the product.",
                    ));
                }
                declared_claims.insert(name);
                Ok((name, value))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let admits = |profile: &crate::identity_facts::AccessProfile| {
            profile.exchange.is_none()
                && profile
                    .requester_clients
                    .as_ref()
                    .is_none_or(|clients| clients.iter().any(|candidate| candidate == client))
                && profile
                    .actor_kind
                    .is_none_or(|kind| kind == assignment.actor_kind)
                && (profile.admitted_actor_kinds.is_empty()
                    || profile
                        .admitted_actor_kinds
                        .contains(&assignment.actor_kind))
        };
        let mut scopes = BTreeSet::new();
        let mut purposes = BTreeSet::new();
        let mut selected = Vec::new();
        for id in profiles {
            let profile = facts
                .access_profiles
                .iter()
                .find(|profile| profile.id == id)
                .ok_or(RoleError("A role's access profile has no identity facts."))?;
            if profile.exchange.is_some() {
                return Err(RoleError(
                    "An exchange profile cannot issue a direct role token.",
                ));
            }
            if !admits(profile) {
                return Err(RoleError(
                    "The access profile does not admit this client or actor kind.",
                ));
            }
            scopes.extend(profile.scopes.iter().cloned());
            purposes.extend(profile.purposes.iter().cloned());
            selected.push(profile);
        }

        for (claim, value) in &usable_claims {
            let is_scope_claim = facts.access_profiles.iter().any(|profile| {
                !profile.scopes.is_empty()
                    && profile.selected_by.get(*claim).is_some_and(|required| {
                        required.iter().collect::<BTreeSet<_>>() == profile.scopes.iter().collect()
                    })
            });
            if is_scope_claim
                && value.as_array().is_some_and(|carried| {
                    carried
                        .iter()
                        .any(|scope| scope.as_str().is_none_or(|scope| !scopes.contains(scope)))
                })
            {
                return Err(RoleError(
                    "A holder claim carries a scope outside the assigned profiles.",
                ));
            }
        }
        let chosen_purpose = match purpose(product) {
            Some(purpose) if purposes.contains(purpose) => Some(purpose),
            Some(_) => {
                return Err(RoleError(
                    "The chosen purpose is absent from the assigned profiles' facts.",
                ))
            }
            None if purposes.len() == 1 => purposes.first().map(String::as_str),
            None => None,
        };
        let matches = |claim: &str, expected: &[String]| {
            if claim == ACTOR_KIND_CLAIM {
                return expected
                    .iter()
                    .all(|value| value == assignment.actor_kind.as_str());
            }
            if claim == "registry_purpose" {
                return chosen_purpose
                    .is_some_and(|purpose| expected.iter().all(|value| value == purpose));
            }
            match usable_claims.get(claim) {
                Some(Value::String(value)) => expected.iter().all(|expected| expected == value),
                Some(Value::Array(values)) => expected
                    .iter()
                    .all(|expected| values.iter().any(|value| value.as_str() == Some(expected))),
                _ => false,
            }
        };
        let carried = |claim: &str| {
            claim == ACTOR_KIND_CLAIM
                || (claim == "registry_purpose" && chosen_purpose.is_some())
                || usable_claims.contains_key(claim)
        };
        let compatible = |profile: &crate::identity_facts::AccessProfile| {
            profile
                .selected_by
                .iter()
                .all(|(claim, expected)| matches(claim, expected))
                && profile.required_claims.iter().all(|claim| carried(claim))
                && !profile.refused_claims.iter().any(|claim| carried(claim))
        };
        for profile in &selected {
            if !compatible(profile)
                || (facts.claims.contains_key("registry_purpose")
                    && !profile.purposes.is_empty()
                    && chosen_purpose.is_none_or(|purpose| {
                        !profile.purposes.iter().any(|allowed| allowed == purpose)
                    }))
            {
                return Err(RoleError(
                    "The holder's token claims cannot be used with the access profile.",
                ));
            }
        }
        if facts.access_profiles.iter().any(|profile| {
            !profile.selected_by.is_empty()
                && admits(profile)
                && compatible(profile)
                && !selected.contains(&profile)
        }) {
            return Err(RoleError(
                "The holder's token claims select an access profile outside the assigned roles.",
            ));
        }
        products.insert(
            product.to_owned(),
            ProductAuthority {
                profiles: selected.iter().map(|profile| profile.id.clone()).collect(),
                scopes: scopes.into_iter().collect(),
                purposes: purposes.into_iter().collect(),
                claims: usable_claims
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value.clone()))
                    .collect(),
            },
        );
    }
    if claims
        .keys()
        .any(|name| !declared_claims.contains(name.as_str()))
    {
        return Err(RoleError("No assigned product declares a holder claim."));
    }
    Ok(RoleAuthority {
        actor_kind: assignment.actor_kind,
        products,
    })
}

fn valid_claim(value: &Value, kind: ClaimType) -> bool {
    let nonempty = |value: &Value| value.as_str().is_some_and(|value| !value.is_empty());
    match kind {
        ClaimType::String => nonempty(value),
        ClaimType::StringArray => value
            .as_array()
            .is_some_and(|items| !items.is_empty() && items.iter().all(nonempty)),
    }
}

#[cfg(test)]
mod tests;
