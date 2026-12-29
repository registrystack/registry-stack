//! Resolve authored development people before constructing a private run snapshot.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::Result;
use registry_platform_config::{
    identity_facts::{ActorKind, IdentityFacts, ACTOR_KIND_CLAIM},
    public_function_access::{
        booking_availability_scope, check_breg_profiles, check_public_browse, BregPublicList,
    },
    service_compiler::{DevelopmentFlows, ProductKind},
    service_roles::{assign_roles, decode_role_document, derive_roles_with_purposes, ServiceRoles},
};
use registry_platform_yaml::{
    escape_pointer_segment, Document, LocalId, Report, Severity, UniqueList,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    dev_facts::DevFacts,
    plan::{Grant, MandateCheck, Plan, Product, ProductPlan, TestPerson},
};

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AuthoredPerson {
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    subject: String,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "super::plan::display_name_schema")
    )]
    display_name: Option<String>,
    /// Set the synthetic email_verified claim in this native preview actor's ID token. Omit to leave the claim out.
    email_verified: Option<bool>,
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::ExternalId")
    )]
    client: String,
    /// Let this service identity use the run token endpoint with a private-key JWT.
    #[serde(default)]
    pub(super) client_credentials: bool,
    /// Job identifiers declared in the roles section of service.yaml.
    #[cfg_attr(feature = "schema", schemars(schema_with = "role_ids_schema"))]
    #[serde(deserialize_with = "registry_platform_config::identity_facts::set")]
    roles: Vec<String>,
    /// Values of claim names declared by the person's roles, grouped by product.
    #[serde(default, deserialize_with = "decode_product_fields")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "product_fields_schema::<AuthoredClaimsSchema>")
    )]
    claims: BTreeMap<Product, BTreeMap<String, Value>>,
    /// Choose a purpose from the purposes the selected product profiles supply.
    #[serde(default, deserialize_with = "decode_product_fields")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "product_fields_schema::<String>")
    )]
    purposes: BTreeMap<Product, String>,
    /// Synthetic-only variations that keep refusal and observability fixtures reproducible.
    #[serde(default, deserialize_with = "decode_product_fields")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "product_fields_schema::<TokenFixture>")
    )]
    token_fixtures: BTreeMap<Product, TokenFixture>,
}

#[cfg(feature = "schema")]
struct AuthoredClaimsSchema;

#[cfg(feature = "schema")]
impl schemars::JsonSchema for AuthoredClaimsSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AuthoredClaims".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        super::plan::claims_schema(generator)
    }
}

#[cfg(feature = "schema")]
fn role_ids_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": generator.subschema_for::<registry_platform_yaml::LocalId>(),
    })
}

#[derive(Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenFixture {
    #[serde(default)]
    omit_claims: Vec<String>,
    purpose: Option<String>,
    evidence_requester_tag: Option<String>,
    scopes: Option<Vec<String>>,
}

// The product enum is a lower-case local ID in values. An authored person's
// claims, purposes and fixture objects have fixed camel-case fields instead.
#[cfg(feature = "schema")]
fn product_fields_schema<T: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    use schemars::JsonSchema;
    let mut schema = BTreeMap::<Product, T>::json_schema(generator);
    let fields = schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
        .expect("a product map has one property per product");
    let product = Product::DocumentGeneration;
    let value = fields
        .remove(product.name())
        .expect("document generation field");
    fields.insert(product.key().to_owned(), value);
    schema
}

fn decode_product_fields<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<Product, T>, D::Error> {
    fn present_field<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<T>, D::Error> {
        T::deserialize(deserializer).map(Some)
    }

    #[derive(Deserialize)]
    #[serde(
        deny_unknown_fields,
        rename_all = "camelCase",
        bound(deserialize = "T: Deserialize<'de>")
    )]
    struct Fields<T> {
        #[serde(default, deserialize_with = "present_field")]
        breg: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        casework: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        evidence: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        notifications: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        booking: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        documents: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        adapter: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        document_generation: Option<T>,
        #[serde(default, deserialize_with = "present_field")]
        discovery: Option<T>,
    }

    let fields = Fields::<T>::deserialize(deserializer)?;
    Ok([
        (Product::Breg, fields.breg),
        (Product::Casework, fields.casework),
        (Product::Evidence, fields.evidence),
        (Product::Notifications, fields.notifications),
        (Product::Booking, fields.booking),
        (Product::Documents, fields.documents),
        (Product::Adapter, fields.adapter),
        (Product::DocumentGeneration, fields.document_generation),
        (Product::Discovery, fields.discovery),
    ]
    .into_iter()
    .filter_map(|(product, field)| field.map(|value| (product, value)))
    .collect())
}

fn client_credentials_field(alias: &str) -> String {
    format!(
        "/people/{}/clientCredentials",
        escape_pointer_segment(alias)
    )
}

fn refusal(document: &Document, field: &str, message: &str) -> Report {
    document.report_with([document.diagnostic_at_value(
        Severity::Error,
        "rstack.dev.invalid-role-assignment",
        field,
        message,
        "Check the person's roles against service.yaml and the product's identity facts.",
    )])
}

/// A run issues no Flow access, because it starts no Flow project. A key that
/// a started product uses keeps its meaning.
fn leave_out_flow_profiles(
    roles: &mut ServiceRoles,
    flows: &DevelopmentFlows,
    products: &[super::plan::ProductPlan],
) {
    for role in roles.values_mut() {
        role.access_profiles
            .retain(|key, _| !flows.names(key) || products.iter().any(|entry| entry.key() == key));
    }
}

pub(super) fn resolve(
    root: &Path,
    document: &Document,
    authored: Plan<AuthoredPerson>,
    flows: Option<&DevelopmentFlows>,
    offline_check: bool,
    mandate_checks: &BTreeMap<LocalId, MandateCheck>,
) -> Result<(Plan, Option<String>, Option<Value>)> {
    super::products::check_automatic_review_completions(root, &authored)?;
    let Plan {
        issuer,
        external_jwks_uri,
        external_breg,
        external_booking,
        products,
        person_audience,
        people,
        function_identities: _,
        connections,
        source_mocks,
        ask_on_start,
        journey_file,
        bindings,
        automatic_review,
        schema_test_people,
        application,
        preview,
    } = authored;
    let mut marked_clients = BTreeSet::new();
    for (alias, person) in people
        .iter()
        .filter(|(_, person)| person.client_credentials)
    {
        let field = client_credentials_field(alias);
        let invalid = |message| refusal(document, &field, message);
        if external_jwks_uri.is_some() {
            return Err(invalid("clientCredentials requires the run's own signing key. Remove externalJwksUri or this opt-in.").into());
        }
        if bindings.names_identity(alias) {
            return Err(invalid("This identity already belongs to a run binding. Choose a separate service identity for clientCredentials.").into());
        }
        if !marked_clients.insert(&person.client) {
            return Err(invalid("Marked identities must use distinct client IDs. Set a different client or remove clientCredentials.").into());
        }
    }
    let (service_roles, service_digest, compiled) = if people.is_empty() && preview.is_none() {
        (None, None, None)
    } else {
        let service = super::plan::resolve_file_inside(
            root,
            Path::new("service.yaml"),
            "/people",
            "sibling service.yaml",
        )
        .map_err(|error| refusal(document, "/people", &error.to_string()))?;
        let bytes = super::plan::read(
            &service,
            registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64 + 1,
        )
        .map_err(|_| {
            refusal(
                document,
                "/people",
                "A readable sibling service.yaml is required for roles.",
            )
        })?;
        let mut roles = decode_role_document(&service.to_string_lossy(), &bytes)?;
        if let Some(flows) = flows {
            leave_out_flow_profiles(&mut roles.roles, flows, &products);
        }
        let compiled = preview
            .as_ref()
            .map(|_| {
                registry_platform_config::service_compiler::plan(
                    &service,
                    registry_platform_config::service_compiler::Options {
                        workspace_root: Some(root),
                        ..Default::default()
                    },
                )
            })
            .transpose()?;
        (
            Some(roles),
            Some(registry_platform_config::sha256_uri(&bytes)),
            compiled,
        )
    };
    let empty_roles = ServiceRoles::new();
    let roles = service_roles
        .as_ref()
        .map_or(&empty_roles, |service| &service.roles);
    let public_roles: BTreeSet<_> = compiled
        .as_ref()
        .into_iter()
        .flat_map(|service| &service.compiled_functions)
        .filter(|function| function.callers.public)
        .filter_map(|function| {
            function
                .as_service
                .as_ref()
                .map(|identity| identity.role.as_str())
        })
        .collect();
    for (name, person) in &people {
        if person
            .roles
            .iter()
            .any(|role| public_roles.contains(role.as_str()))
        {
            return Err(refusal(
                document,
                &format!("/people/{}/roles", escape_pointer_segment(name)),
                "A public function's service role belongs only to its generated client. Remove it from this person's roles.",
            ).into());
        }
        let assignment = assign_roles(roles, &person.roles).map_err(|error| {
            refusal(
                document,
                &format!("/people/{}/roles", escape_pointer_segment(name)),
                &error.to_string(),
            )
        })?;
        if person.client_credentials
            && (assignment.actor_kind
                != registry_platform_config::identity_facts::ActorKind::Service
                || assignment.profiles.is_empty())
        {
            return Err(refusal(
                document,
                &client_credentials_field(name),
                "clientCredentials requires a service role with a product grant.",
            )
            .into());
        }
    }

    let mut served_identities: BTreeMap<
        String,
        registry_platform_config::service_roles::ServiceRole,
    > = BTreeMap::new();
    if let Some(service) = &compiled {
        for identity in service
            .compiled_functions
            .iter()
            .filter_map(|function| function.as_service.as_ref())
        {
            let role_id = identity.role.as_str();
            let Some(role) = roles.get(role_id) else {
                continue;
            };
            let selected = served_identities
                .entry(role_id.to_owned())
                .or_insert_with(|| {
                    let mut selected = role.clone();
                    selected.access_profiles.clear();
                    selected
                });
            for reference in &identity.products {
                let kind = reference.kind.as_str();
                let entry = products.iter().find(|entry| {
                    entry.product.name() == kind && entry.id.as_ref().is_none_or(|id| Some(id) == reference.project.as_ref())
                }).ok_or_else(|| refusal(document, "/preview", "A function's service identity names a product absent from the development plan."))?;
                let profiles = role.access_profiles.get(entry.key()).or_else(|| role.access_profiles.get(kind))
                    .ok_or_else(|| refusal(document, "/preview", "A function's service identity is missing the addressed project's role profile."))?;
                selected
                    .access_profiles
                    .insert(entry.key().to_owned(), profiles.clone());
            }
        }
    }
    let mut clients: BTreeSet<String> = people
        .values()
        .map(|person| person.client.clone())
        .collect();
    let service_id = compiled.as_ref().and_then(|service| service.service_id());
    for role in served_identities.keys() {
        let client = format!(
            "{}-functions-{role}",
            service_id.expect("functions name a service")
        );
        if registry_platform_yaml::LocalId::new(client.as_str()).is_err() || !clients.insert(client)
        {
            return Err(refusal(
                document,
                "/preview",
                "The function service role's generated client ID is too long or already in use.",
            )
            .into());
        }
    }
    let mut facts = if people.is_empty() && served_identities.is_empty() {
        BTreeMap::new()
    } else {
        super::dev_facts::load(
            root,
            &issuer,
            external_jwks_uri.as_deref(),
            &products,
            &clients,
            &bindings,
            offline_check,
        )?
    };
    if let Some(service) = &service_roles {
        let assigned: BTreeSet<&str> = people
            .values()
            .flat_map(|person| person.roles.iter().map(String::as_str))
            .collect();
        service.validate_development_references(&assigned, |product, id| {
            facts.get(product).map(|facts| {
                facts
                    .facts
                    .access_profiles
                    .iter()
                    .any(|profile| profile.id == id)
            })
        })?;
    }
    let mut resolved = BTreeMap::new();
    for (name, person) in people {
        let field = format!("/people/{}/roles", escape_pointer_segment(&name));
        let person = resolve_person(
            person,
            roles,
            &facts,
            &products,
            external_jwks_uri.is_none(),
        )
        .map_err(|message| refusal(document, &field, &message))?;
        if person.client_credentials
            && person
                .grants
                .values()
                .chain(person.project_grants.values())
                .any(|grant| {
                    registry_platform_httputil::validate_requested_scopes(&grant.scopes).is_err()
                })
        {
            return Err(refusal(document, &client_credentials_field(&name),
                "clientCredentials requires each grant to supply 1 to 32 distinct scopes that encode within 4096 bytes.").into());
        }
        resolved.insert(name, person);
    }
    let mut public_breg_lists: BTreeMap<String, BTreeMap<String, Vec<BregPublicList>>> =
        BTreeMap::new();
    let function_identities = served_identities
        .into_iter()
        .map(|(id, role)| {
            let client = format!(
                "{}-functions-{id}",
                service_id.expect("functions name a service")
            );
            let person = AuthoredPerson {
                subject: client.clone(),
                client,
                email_verified: None,
                client_credentials: false,
                display_name: None,
                roles: vec![id.clone()],
                claims: BTreeMap::new(),
                purposes: BTreeMap::new(),
                token_fixtures: BTreeMap::new(),
            };
            if let Some(message) = unavailable_function_claims(&role, &facts, &products) {
                return Err(document.report_with([document.diagnostic_at_value(
                    Severity::Error,
                    "rstack.dev.invalid-role-assignment",
                    "/preview",
                    &format!("Function service role {id}: {message}"),
                    "Give this role its own BReg access profile that reads no such claim, and limit that profile by operations, fields and lookups. If a signed-in person calls the function, reach BReg through asCaller instead, so the person's claims apply.",
                )]));
            }
            let identity = resolve_person(
                person,
                &BTreeMap::from([(id.clone(), role)]),
                &facts,
                &products,
                true,
            )
            .map_err(|message| {
                refusal(
                    document,
                    "/preview",
                    &format!("Function service role {id}: {message}"),
                )
            })?;
            if public_roles.contains(id.as_str()) {
                let lists =
                    check_public_grants(&identity, &products, &facts).map_err(|message| {
                        refusal(
                            document,
                            "/preview",
                            &format!("Public service role {id}: {message}"),
                        )
                    })?;
                public_breg_lists.insert(id.clone(), lists);
            }
            Ok::<_, Report>((id, identity))
        })
        .collect::<Result<_, _>>()?;
    if let Some(service) = &compiled {
        check_public_browse_parity(service, &products, &public_breg_lists)?;
    }
    let mut plan = Plan {
        issuer,
        external_jwks_uri,
        external_breg,
        external_booking,
        products,
        person_audience,
        people: resolved,
        function_identities,
        connections,
        source_mocks,
        ask_on_start,
        journey_file,
        bindings,
        automatic_review,
        schema_test_people,
        application,
        preview,
    };
    plan.breg_client_declarations().map_err(|error| {
        document.report_with([document.diagnostic_at_value(
            Severity::Error,
            super::products::BREG_CLIENT_KIND_CONFLICT,
            "/people",
            &error.to_string(),
            "Use clients that carry a single actor kind for each BReg project.",
        )])
    })?;
    resolve_mandate_identities(document, &mut plan, mandate_checks, &facts)?;
    let review_access =
        if plan.preview.is_some() && plan.bindings.casework_context_provider.is_some() {
            plan.products
                .iter()
                .find(|entry| entry.product == Product::Breg)
                .and_then(|entry| facts.get_mut(entry.key()))
                .and_then(|facts| facts.breg_access.take())
        } else {
            None
        };
    Ok((plan, service_digest, review_access))
}

fn resolve_mandate_identities(
    document: &Document,
    plan: &mut Plan,
    checks: &BTreeMap<LocalId, MandateCheck>,
    facts: &BTreeMap<String, DevFacts>,
) -> Result<()> {
    let mut errors = Vec::new();
    let actors: BTreeSet<_> = plan
        .preview
        .iter()
        .flat_map(|preview| preview.actor_names())
        .collect();
    for (register, check) in checks {
        let project = &plan.products[check.product_index];
        let access = facts[project.key()]
            .breg_access
            .as_ref()
            .expect("BReg access explanation");
        // One held profile must cover the whole union. A token fixture
        // can narrow the grant, so check the scope it actually carries.
        let profiles: Vec<_> = access["explanation"]["mandateChecks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let resources = entry["resources"].as_array()?;
                if !check
                    .sources
                    .iter()
                    .all(|source| resources.iter().any(|id| id == source))
                {
                    return None;
                }
                Some((
                    entry["profileId"].as_str()?,
                    entry["requiredScopes"].as_array()?,
                ))
            })
            .collect();
        let mut candidates: Vec<_> = plan
            .people
            .iter_mut()
            .filter_map(|(alias, person)| {
                if person.client_credentials
                    || plan.bindings.names_identity(alias)
                    || actors.contains(alias.as_str())
                    || person.checks_mandates()
                {
                    return None;
                }
                let grant = match &project.id {
                    Some(id) => person.project_grants.get_mut(id),
                    None => person.grants.get_mut(&project.product),
                }?;
                let [scope] = grant.scopes.as_slice() else {
                    return None;
                };
                if grant.claims.get(ACTOR_KIND_CLAIM)?.as_str()? != ActorKind::Service.as_str() {
                    return None;
                }
                profiles
                    .iter()
                    .any(|(id, required)| {
                        grant.holds(id) && required.iter().all(|value| value == scope)
                    })
                    .then_some(grant.breg_role.as_mut()?)
            })
            .collect();
        if let [role] = candidates.as_mut_slice() {
            role.mandate_register = Some(register.clone());
        } else {
            let sources = check.sources.iter().cloned().collect::<Vec<_>>().join(", ");
            errors.push(document.diagnostic_at_value(
                Severity::Error,
                "rstack.dev.mandate-check-identity",
                "/people",
                &format!("Register {register} needs exactly one service identity in people whose BReg access profile allows mandateChecks for {sources}, with one scope and no other use in this run. Found {}.", candidates.len()),
                "Add one service identity with that role to people, or remove the extra one.",
            ));
        }
    }
    if !errors.is_empty() {
        return Err(document.report_with(errors).into());
    }
    Ok(())
}

fn check_public_browse_parity(
    service: &registry_platform_config::service_compiler::ServicePlan,
    products: &[ProductPlan],
    public_breg_lists: &BTreeMap<String, BTreeMap<String, Vec<BregPublicList>>>,
) -> Result<(), Report> {
    let mut browse_diagnostics = Vec::new();
    for function in service
        .compiled_functions
        .iter()
        .filter(|function| function.callers.public)
    {
        let Some(authority) = &function.as_service else {
            continue;
        };
        let role_lists = public_breg_lists.get(authority.role.as_str());
        let mut breg_lists = Vec::new();
        for reference in authority
            .products
            .iter()
            .filter(|reference| reference.kind == ProductKind::Breg)
        {
            if let Some(entry) = products.iter().find(|entry| {
                entry.product == Product::Breg
                    && entry
                        .id
                        .as_ref()
                        .is_none_or(|id| Some(id) == reference.project.as_ref())
            }) {
                if let Some(lists) = role_lists.and_then(|map| map.get(entry.key())) {
                    breg_lists.extend(lists.iter());
                }
            }
        }
        check_public_browse(
            service.document(),
            &function.id,
            function.callers.public_browse,
            &breg_lists,
            &mut browse_diagnostics,
        );
    }
    if !browse_diagnostics.is_empty() {
        return Err(service.document().report_with(browse_diagnostics));
    }
    Ok(())
}

fn check_public_grants(
    identity: &TestPerson,
    products: &[ProductPlan],
    facts: &BTreeMap<String, DevFacts>,
) -> Result<BTreeMap<String, Vec<BregPublicList>>, String> {
    let mut audiences = BTreeSet::new();
    let mut breg_lists = BTreeMap::new();
    for (product, grant) in products
        .iter()
        .filter_map(|product| identity.grant_for(product).map(|grant| (product, grant)))
    {
        if !audiences.insert(&product.audience) {
            return Err(
                "Each product reached by a public identity needs a distinct audience.".to_owned(),
            );
        }
        let facts = facts
            .get(product.key())
            .ok_or_else(|| format!("{} has no checked identity facts.", product.key()))?;
        let mut profiles = vec![grant.profile.clone()];
        profiles.extend_from_slice(&grant.additional_profiles);
        let scopes = match product.product {
            Product::Breg => {
                let explanation = facts
                    .breg_access
                    .as_ref()
                    .and_then(|report| report.get("explanation"))
                    .ok_or_else(|| {
                        "BReg did not return a checked access explanation.".to_owned()
                    })?;
                let checked = check_breg_profiles(explanation, &profiles, &identity.client)
                    .map_err(|error| error.to_string())?;
                breg_lists.insert(product.key().to_owned(), checked.lists);
                checked.scopes
            }
            Product::Booking => {
                booking_availability_scope(&facts.facts, &profiles, &identity.client)
                    .map(|scope| BTreeSet::from([scope.to_owned()]))
                    .map_err(|error| error.to_string())?
            }
            other => {
                return Err(format!(
                    "{} is outside the public function read contract.",
                    other.name()
                ))
            }
        };
        if scopes != grant.scopes.iter().cloned().collect() {
            return Err(format!(
                "{} carries scopes outside its checked public profiles.",
                product.key()
            ));
        }
    }
    Ok(breg_lists)
}

/// Name the holder claims a function's BReg profiles need. Neither this run nor
/// generated identity configuration gives a function's service identity any.
fn unavailable_function_claims(
    role: &registry_platform_config::service_roles::ServiceRole,
    facts: &BTreeMap<String, DevFacts>,
    products: &[ProductPlan],
) -> Option<String> {
    products
        .iter()
        .filter(|entry| entry.product == Product::Breg)
        .find_map(|entry| {
            let held = role.access_profiles.get(entry.key())?;
            let source = facts.get(entry.key())?;
            source.facts.access_profiles.iter().find_map(|profile| {
                let supplied = source.principal_claims.get(&profile.id);
                let missing: Vec<_> = profile
                    .required_claims
                    .iter()
                    .filter(|claim| {
                        !matches!(claim.as_str(), ACTOR_KIND_CLAIM | "registry_purpose")
                            && Some(*claim) != supplied
                    })
                    .map(String::as_str)
                    .collect();
                (held.contains(&profile.id) && !missing.is_empty()).then(|| {
                    format!(
                        "BReg access profile {} reads the claim {} in a row boundary or a lookup. A function's service identity carries no such claim, here or in the identity configuration that rstack identity generates.",
                        profile.id,
                        missing.join(", ")
                    )
                })
            })
        })
}

fn resolve_person(
    mut person: AuthoredPerson,
    roles: &ServiceRoles,
    facts: &BTreeMap<String, super::dev_facts::DevFacts>,
    products: &[super::plan::ProductPlan],
    synthetic: bool,
) -> Result<TestPerson, String> {
    let assignment = assign_roles(roles, &person.roles).map_err(|error| error.to_string())?;
    if !synthetic && !person.token_fixtures.is_empty() {
        return Err("Token fixtures require the synthetic development issuer.".to_owned());
    }
    let mut grants = BTreeMap::new();
    let mut project_grants = BTreeMap::new();
    let mut assigned_kinds = BTreeSet::new();
    for (name, profiles) in assignment.profiles {
        let entry = products
            .iter()
            .find(|entry| entry.key() == name)
            .ok_or("A role names no exact development project.")?;
        let product = entry.product;
        assigned_kinds.insert(product);
        let source = facts
            .get(name)
            .ok_or("A role's product has no identity facts.")?;
        let mut claims = person.claims.get(&product).cloned().unwrap_or_default();
        let mut product_roles: ServiceRoles = person
            .roles
            .iter()
            .filter_map(|id| {
                let mut role = roles.get(id)?.clone();
                role.access_profiles.retain(|product, _| product == name);
                (!role.access_profiles.is_empty()).then(|| (id.clone(), role))
            })
            .collect();

        // The issuer supplies the selected profile's principal from the authored
        // subject. Validate against that value without letting the holder replace it.
        let principal_claims: std::collections::BTreeSet<_> = profiles
            .iter()
            .filter_map(|id| source.principal_claims.get(*id))
            .collect();
        if principal_claims.len() > 1 {
            return Err(
                "A person's profiles for a product must share its principal claim.".to_owned(),
            );
        }
        if let Some(principal) = principal_claims
            .first()
            .filter(|name| name.as_str() != "sub" || source.facts.claims.contains_key("sub"))
        {
            if claims
                .insert((*principal).clone(), json!(person.subject))
                .is_some()
            {
                return Err("The holder cannot replace a product's principal claim.".to_owned());
            }
            for role in product_roles.values_mut() {
                role.claims.push((*principal).clone());
            }
        }
        if product == Product::Evidence {
            let tags: std::collections::BTreeSet<_> = source
                .facts
                .access_profiles
                .iter()
                .filter(|profile| profiles.contains(profile.id.as_str()))
                .filter_map(|profile| profile.selected_by.get("evidence_tags"))
                .flatten()
                .cloned()
                .collect();
            if !tags.is_empty() {
                if claims
                    .insert("evidence_tags".to_owned(), json!(tags))
                    .is_some()
                {
                    return Err("The holder cannot replace Evidence requester tags.".to_owned());
                }
                for role in product_roles.values_mut() {
                    role.claims.push("evidence_tags".to_owned());
                }
            }
        }
        let role_ids: Vec<_> = product_roles.keys().cloned().collect();
        let purpose = person.purposes.get(&product).cloned();
        // The owner reports the product kind in its facts. Project aliases
        // have already been resolved to exactly one owner's facts above.
        let mut named_facts;
        let facts = if entry.id.is_some() {
            named_facts = source.facts.clone();
            named_facts.product = name.to_owned();
            &named_facts
        } else {
            &source.facts
        };
        let authority = derive_roles_with_purposes(
            &product_roles,
            &role_ids,
            &person.client,
            &claims,
            |_| Some(facts),
            |_| purpose.as_deref(),
        )
        .map_err(|error| error.to_string())?;
        let mut authority = authority
            .products
            .into_values()
            .next()
            .expect("one product");
        let primary = authority
            .profiles
            .first()
            .expect("a role has a profile")
            .clone();
        authority.claims.insert(
            ACTOR_KIND_CLAIM.to_owned(),
            json!(assignment.actor_kind.as_str()),
        );
        let mut purpose = match purpose {
            Some(purpose) if authority.purposes.contains(&purpose) => Some(purpose),
            Some(_) => {
                return Err(
                    "The requested purpose is absent from the assigned profiles' facts.".to_owned(),
                )
            }
            None if product == Product::Evidence => None,
            None if authority.purposes.len() == 1 => authority.purposes.first().cloned(),
            None if authority.purposes.is_empty() => None,
            None => return Err("Choose one purpose supplied by the assigned profiles.".to_owned()),
        };
        let breg_role = if product == Product::Breg {
            let profiles = facts
                .access_profiles
                .iter()
                .filter(|profile| {
                    profile.scopes.is_empty() && authority.profiles.contains(&profile.id)
                })
                .map(|profile| profile.id.clone())
                .collect();
            Some(super::plan::BregRole {
                kind: assignment.actor_kind,
                scope_free_profiles: UniqueList::new(profiles)
                    .map_err(|error| error.to_string())?,
                mandate_register: None,
            })
        } else {
            None
        };
        let fixture = person.token_fixtures.remove(&product);
        if let Some(fixture) = fixture {
            if entry.id.is_some() {
                return Err("A kind-based token fixture cannot select a named project.".to_owned());
            }
            if fixture.omit_claims.iter().any(|claim| {
                principal_claims.iter().any(|principal| *principal == claim)
                    || (product == Product::Evidence
                        && matches!(claim.as_str(), ACTOR_KIND_CLAIM | "evidence_tags"))
            }) {
                return Err(
                    "A synthetic token fixture cannot omit a signer-owned claim.".to_owned(),
                );
            }
            apply_fixture(
                &source.facts,
                product,
                &person.client,
                &fixture,
                &mut authority.claims,
                &mut authority.scopes,
                &mut purpose,
            )?;
        }
        for id in &profiles {
            if let Some(principal) = source.principal_claims.get(*id) {
                authority.claims.remove(principal);
            }
        }
        if let Some(purpose) = purpose {
            authority
                .claims
                .insert("registry_purpose".to_owned(), json!(purpose));
        }
        let grant = Grant {
            profile: primary,
            additional_profiles: authority.profiles.into_iter().skip(1).collect(),
            breg_role,
            scopes: authority.scopes,
            claims: authority.claims.into_iter().collect(),
        };
        if let Some(id) = &entry.id {
            project_grants.insert(id.clone(), grant);
        } else {
            grants.insert(product, grant);
        }
    }
    if person
        .claims
        .keys()
        .chain(person.purposes.keys())
        .any(|kind| !assigned_kinds.contains(kind))
        || !person.token_fixtures.is_empty()
    {
        return Err("Holder claim values, purposes and token fixtures require an assigned profile for the product.".to_owned());
    }
    Ok(TestPerson {
        subject: person.subject,
        display_name: person.display_name,
        email_verified: person.email_verified,
        client: person.client,
        client_credentials: person.client_credentials,
        grants,
        project_grants,
    })
}

fn apply_fixture(
    facts: &IdentityFacts,
    product: Product,
    client: &str,
    fixture: &TokenFixture,
    claims: &mut BTreeMap<String, Value>,
    scopes: &mut Vec<String>,
    purpose: &mut Option<String>,
) -> Result<(), String> {
    if let Some(narrowed) = &fixture.scopes {
        let distinct = narrowed.iter().collect::<std::collections::BTreeSet<_>>();
        if distinct.len() != narrowed.len() || narrowed.iter().any(|scope| !scopes.contains(scope))
        {
            return Err("A synthetic token fixture may only narrow derived scopes.".to_owned());
        }
        for profile in &facts.access_profiles {
            for (claim, selected) in &profile.selected_by {
                if !profile.scopes.is_empty()
                    && profile
                        .scopes
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        == selected.iter().collect()
                    && claims
                        .get(claim)
                        .and_then(Value::as_array)
                        .is_some_and(|values| {
                            values.iter().any(|value| {
                                value.as_str().is_none_or(|scope| {
                                    !narrowed.iter().any(|allowed| allowed == scope)
                                })
                            })
                        })
                {
                    return Err(
                        "A narrowed fixture cannot retain a broader alternate scope claim."
                            .to_owned(),
                    );
                }
            }
        }
        scopes.clone_from(narrowed);
    }
    if facts.access_profiles.iter().any(|candidate| {
        candidate
            .requester_clients
            .as_ref()
            .is_none_or(|ids| ids.iter().any(|id| id == client))
            && candidate.scopes.iter().all(|scope| scopes.contains(scope))
            && fixture
                .omit_claims
                .iter()
                .any(|claim| candidate.refused_claims.contains(claim))
    }) {
        return Err("Omitting a refused claim could admit another profile.".to_owned());
    }
    for claim in &fixture.omit_claims {
        if claims.remove(claim).is_none() {
            return Err(
                "A synthetic token fixture may omit only a claim the role supplies.".to_owned(),
            );
        }
    }
    if let Some(context) = &fixture.purpose {
        if purpose.is_some()
            || !super::plan::identifier(context)
            || facts.access_profiles.iter().any(|candidate| {
                candidate.purposes.contains(context)
                    && candidate.scopes.iter().all(|scope| scopes.contains(scope))
                    && candidate
                        .requester_clients
                        .as_ref()
                        .is_none_or(|ids| ids.iter().any(|id| id == client))
                    && candidate
                        .required_claims
                        .iter()
                        .all(|claim| claim == "registry_purpose" || claims.contains_key(claim))
            })
        {
            return Err("A synthetic purpose may only add context when it cannot satisfy another product profile.".to_owned());
        }
        *purpose = Some(context.clone());
    }
    if let Some(tag) = &fixture.evidence_requester_tag {
        let unknown_tag = facts.access_profiles.iter().all(|candidate| {
            candidate.id != *tag
                && candidate
                    .selected_by
                    .values()
                    .all(|values| !values.contains(tag))
        });
        if product != Product::Evidence || !super::plan::identifier(tag) || !unknown_tag {
            return Err("A synthetic Evidence refusal needs a requester tag absent from the product's facts.".to_owned());
        }
        claims.insert("evidence_tags".to_owned(), json!([tag]));
    }
    Ok(())
}

#[cfg(test)]
mod token_shapes;

#[cfg(test)]
pub(super) fn preview_viewer(authored: AuthoredPerson) -> TestPerson {
    use registry_platform_config::identity_facts::{Admission, ClaimType};

    let mut facts = IdentityFacts::new(
        "breg",
        "https://issuer.example.test",
        "registry-service",
        Admission::Unrestricted,
    );
    facts.claims.insert("office".to_owned(), ClaimType::String);
    facts.access_profiles = serde_json::from_value(json!([{
        "id": "viewer", "scopes": ["registry.read"], "requiredClaims": ["office"]
    }]))
    .unwrap();
    let facts = BTreeMap::from([(
        "breg".to_owned(),
        DevFacts {
            facts,
            breg_access: None,
            principal_claims: BTreeMap::new(),
        },
    )]);
    let roles = serde_json::from_value(json!({"reader": {
        "actorKind": "human", "claims": ["office"], "accessProfiles": {"breg": ["viewer"]}
    }}))
    .unwrap();
    let products = [ProductPlan {
        id: None,
        product: Product::Breg,
        project: ".".into(),
        audience: "registry-service".to_owned(),
    }];
    resolve_person(authored, &roles, &facts, &products, true).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_config::identity_facts::{Admission, ClaimType};

    #[test]
    fn product_names_use_the_same_fixed_fields_for_claims_purposes_and_token_fixtures() {
        let person = |key: &str| {
            serde_json::from_value::<AuthoredPerson>(json!({
                "subject": "person", "client": "cli", "roles": ["reader"],
                "claims": {key: {}}, "purposes": {key: "issue"}, "tokenFixtures": {key: {}},
            }))
        };
        let authored = person("documentGeneration").expect("product fields");
        let product = Product::DocumentGeneration;
        assert!(authored.claims.contains_key(&product));
        assert!(authored.purposes.contains_key(&product));
        assert!(authored.token_fixtures.contains_key(&product));
        for invalid in ["document-generation", "documentgeneration", "render"] {
            assert!(person(invalid).is_err());
        }
    }

    fn facts() -> IdentityFacts {
        let mut facts = IdentityFacts::new(
            "breg",
            "https://issuer.example.test",
            "urn:test:breg",
            Admission::Unrestricted,
        );
        facts
            .claims
            .insert("district".to_owned(), ClaimType::String);
        facts.access_profiles = serde_json::from_value(json!([{
            "id": "publisher", "scopes": ["statistics:publish"]
        }, {
            "id": "operator", "scopes": [], "purposes": ["statistics"], "requiredClaims": ["district"]
        }])).unwrap();
        facts
    }

    #[test]
    fn private_breg_role_snapshot_contains_exactly_the_assigned_scope_free_profiles() {
        let mut facts = facts();
        facts
            .access_profiles
            .push(serde_json::from_value(json!({"id": "unassigned", "scopes": []})).unwrap());
        let facts = BTreeMap::from([(
            "breg".to_owned(),
            crate::dev_facts::DevFacts {
                facts,
                breg_access: None,
                principal_claims: BTreeMap::new(),
            },
        )]);
        let roles = serde_json::from_value(json!({"staff": {
            "actorKind": "human", "claims": ["district"],
            "accessProfiles": {"breg": ["operator", "publisher"]}
        }}))
        .unwrap();
        let person = serde_json::from_value(json!({
            "subject": "synthetic-staff", "client": "staff", "roles": ["staff"],
            "claims": {"breg": {"district": "central"}}
        }))
        .unwrap();
        let products = [crate::plan::ProductPlan {
            id: None,
            product: Product::Breg,
            project: ".".into(),
            audience: "urn:test:breg".to_owned(),
        }];

        let person = resolve_person(person, &roles, &facts, &products, true).unwrap();
        let grant = person.grant_for(&products[0]).unwrap();
        assert_eq!(grant.scopes, ["statistics:publish"]);
        assert_eq!(
            serde_json::to_value(grant.breg_role.as_ref().unwrap()).unwrap(),
            json!({"kind": "human", "scope_free_profiles": ["operator"]})
        );
    }

    #[test]
    fn a_function_role_names_the_claim_its_breg_profile_cannot_get() {
        let facts = BTreeMap::from([(
            "breg".to_owned(),
            crate::dev_facts::DevFacts {
                facts: facts(),
                breg_access: None,
                principal_claims: BTreeMap::new(),
            },
        )]);
        let products = [crate::plan::ProductPlan {
            id: None,
            product: Product::Breg,
            project: ".".into(),
            audience: "urn:test:breg".to_owned(),
        }];
        let role = |profile: &str| {
            serde_json::from_value(json!({
                "actorKind": "service", "accessProfiles": {"breg": [profile]}
            }))
            .unwrap()
        };
        assert_eq!(
            unavailable_function_claims(&role("operator"), &facts, &products).unwrap(),
            "BReg access profile operator reads the claim district in a row boundary or a lookup. A function's service identity carries no such claim, here or in the identity configuration that rstack identity generates."
        );
        assert_eq!(
            unavailable_function_claims(&role("publisher"), &facts, &products),
            None
        );
    }

    #[test]
    fn synthetic_context_needs_disjoint_profile_admission_and_preserves_exact_scopes() {
        let facts = facts();
        let fixture = TokenFixture {
            purpose: Some("statistics".to_owned()),
            ..Default::default()
        };
        let mut claims = BTreeMap::new();
        let mut scopes = vec!["statistics:publish".to_owned()];
        let mut purpose = None;
        apply_fixture(
            &facts,
            Product::Breg,
            "publisher",
            &fixture,
            &mut claims,
            &mut scopes,
            &mut purpose,
        )
        .unwrap();
        assert_eq!(scopes, ["statistics:publish"]);
        assert_eq!(purpose.as_deref(), Some("statistics"));

        claims.insert("district".to_owned(), json!("fixture"));
        assert!(apply_fixture(
            &facts,
            Product::Breg,
            "publisher",
            &fixture,
            &mut claims,
            &mut scopes,
            &mut None
        )
        .is_err());
    }

    #[test]
    fn a_synthetic_scope_fixture_can_never_add_a_non_derived_scope() {
        let fixture = TokenFixture {
            scopes: Some(vec!["statistics:read".to_owned()]),
            ..Default::default()
        };
        let mut scopes = vec!["statistics:publish".to_owned()];
        assert!(apply_fixture(
            &facts(),
            Product::Breg,
            "publisher",
            &fixture,
            &mut BTreeMap::new(),
            &mut scopes,
            &mut None
        )
        .is_err());
        assert_eq!(scopes, ["statistics:publish"]);
    }

    #[test]
    fn public_breg_dev_parity_checks_browse_approval_unused_marker_and_dedicated_scope() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("registry")).unwrap();
        std::fs::create_dir_all(root.join("functions/browse")).unwrap();
        std::fs::create_dir_all(root.join("functions/search")).unwrap();
        std::fs::write(root.join("registry/registry.yaml"), "").unwrap();
        std::fs::write(root.join("manifest.yaml"), "").unwrap();
        std::fs::write(root.join("functions/browse/index.ts"), "").unwrap();
        std::fs::write(root.join("functions/search/index.ts"), "").unwrap();

        let service_file = root.join("service.yaml");
        let write_service = |browse_callers: &str, search_callers: &str| {
            std::fs::write(
                &service_file,
                format!(
                    "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\n\
kind: RStackService\n\
service: {{manifest: manifest.yaml, publicService: directory}}\n\
products: {{breg: {{projects: {{providers: {{path: registry}}}}}}}}\n\
roles:\n\
\x20\x20public-browse: {{actorKind: service, accessProfiles: {{breg: [open]}}}}\n\
\x20\x20public-search: {{actorKind: service, accessProfiles: {{breg: [search]}}}}\n\
functions:\n\
\x20\x20browse:\n\
\x20\x20\x20\x20callers: {browse_callers}\n\
\x20\x20\x20\x20asService: {{role: public-browse, products: [providers]}}\n\
\x20\x20search:\n\
\x20\x20\x20\x20callers: {search_callers}\n\
\x20\x20\x20\x20asService: {{role: public-search, products: [providers]}}\n"
                ),
            )
            .unwrap();
            registry_platform_config::service_compiler::plan(
                &service_file,
                registry_platform_config::service_compiler::Options {
                    workspace_root: Some(&root),
                    ..Default::default()
                },
            )
            .unwrap()
        };

        let explanation = json!({
            "apiVersion": "id.registrystack.org/formats/breg/access-explanation/v2",
            "kind": "BRegAccessExplanation",
            "claimContract": {},
            "claimContractError": null,
            "routes": {"entries": []},
            "recordTypes": [{
                "recordType": "provider",
                "profiles": [
                    {
                        "id": "open",
                        "actorKind": "service",
                        "requesterClients": ["directory-functions-public-browse"],
                        "requiredScopes": ["providers:public-browse"],
                        "operations": ["list"],
                        "allowCount": false,
                        "allowDataExport": false,
                        "revisionAccess": false
                    },
                    {
                        "id": "search",
                        "actorKind": "service",
                        "requesterClients": ["directory-functions-public-search"],
                        "requiredScopes": ["providers:public-search"],
                        "operations": ["list"],
                        "requiredFilters": [{"fields": ["name"], "minimumLength": 4}],
                        "allowCount": false,
                        "allowDataExport": false,
                        "revisionAccess": false
                    }
                ]
            }],
            "actions": {"access": [], "routes": [], "actions": []},
            "statisticalDatasets": [],
            "externalViews": [],
            "refreshExternalProjections": [],
            "mandateChecks": []
        });
        let mut identity_facts = IdentityFacts::new(
            "breg",
            "https://issuer.example.test",
            "urn:test:providers",
            Admission::Unrestricted,
        );
        identity_facts.access_profiles = serde_json::from_value(json!([
            {"id": "open", "scopes": ["providers:public-browse"]},
            {"id": "search", "scopes": ["providers:public-search"]}
        ]))
        .unwrap();
        let dev_facts = BTreeMap::from([(
            "providers".to_owned(),
            crate::dev_facts::DevFacts {
                facts: identity_facts,
                breg_access: Some(json!({"explanation": explanation})),
                principal_claims: BTreeMap::new(),
            },
        )]);
        let products = [ProductPlan {
            id: Some(registry_platform_yaml::LocalId::new("providers").unwrap()),
            product: Product::Breg,
            project: root.join("registry"),
            audience: "urn:test:providers".to_owned(),
        }];

        let mut role_lists = BTreeMap::new();
        for (role_id, profile_id) in [("public-browse", "open"), ("public-search", "search")] {
            let client = format!("directory-functions-{role_id}");
            let role_map = serde_json::from_value(json!({
                role_id: {"actorKind": "service", "accessProfiles": {"providers": [profile_id]}}
            }))
            .unwrap();
            let person = AuthoredPerson {
                subject: client.clone(),
                client,
                email_verified: None,
                client_credentials: false,
                display_name: None,
                roles: vec![role_id.to_owned()],
                claims: BTreeMap::new(),
                purposes: BTreeMap::new(),
                token_fixtures: BTreeMap::new(),
            };
            let identity = resolve_person(person, &role_map, &dev_facts, &products, true).unwrap();
            let checked = check_public_grants(&identity, &products, &dev_facts).unwrap();
            role_lists.insert(role_id.to_owned(), checked);
        }

        // Approved browse + search-only without browse passes.
        let valid = write_service("{public: {browse: owner-approved}}", "{public: {}}");
        check_public_browse_parity(&valid, &products, &role_lists).unwrap();

        // Missing browse approval AND unused browse marker are both reported in one run.
        let invalid = write_service("{public: {}}", "{public: {browse: owner-approved}}");
        let report = check_public_browse_parity(&invalid, &products, &role_lists).unwrap_err();
        let pairs: Vec<(&str, &str)> = report
            .diagnostics()
            .iter()
            .map(|d| (d.code.as_str(), d.path.as_str()))
            .collect();
        assert!(
            pairs.contains(&(
                "rstack.service.function-public-browse",
                "/functions/browse/callers/public"
            )) && pairs.contains(&(
                "rstack.service.function-public-browse-unused",
                "/functions/search/callers/public/browse"
            )),
            "{report:?}"
        );

        // Dedicated public scope parity: sharing the public profile's only scope with a
        // non-selected profile is refused by check_public_grants.
        let mut shared_explanation = explanation.clone();
        shared_explanation["recordTypes"][0]["profiles"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "staff",
                "actorKind": "human",
                "requesterClients": ["staff-app"],
                "requiredScopes": ["providers:public-search"],
                "operations": ["list"],
                "allowCount": false,
                "allowDataExport": false,
                "revisionAccess": false
            }));
        let shared_dev_facts = BTreeMap::from([(
            "providers".to_owned(),
            crate::dev_facts::DevFacts {
                facts: dev_facts["providers"].facts.clone(),
                breg_access: Some(json!({"explanation": shared_explanation})),
                principal_claims: BTreeMap::new(),
            },
        )]);
        let search_client = "directory-functions-public-search".to_owned();
        let search_role_map = serde_json::from_value(json!({
            "public-search": {"actorKind": "service", "accessProfiles": {"providers": ["search"]}}
        }))
        .unwrap();
        let search_person = AuthoredPerson {
            subject: search_client.clone(),
            client: search_client,
            email_verified: None,
            client_credentials: false,
            display_name: None,
            roles: vec!["public-search".to_owned()],
            claims: BTreeMap::new(),
            purposes: BTreeMap::new(),
            token_fixtures: BTreeMap::new(),
        };
        let search_identity = resolve_person(
            search_person,
            &search_role_map,
            &shared_dev_facts,
            &products,
            true,
        )
        .unwrap();
        let scope_err =
            check_public_grants(&search_identity, &products, &shared_dev_facts).unwrap_err();
        assert!(
            scope_err.contains(
                "BReg profile search requires no scope that no other profile in the project requires"
            ),
            "{scope_err}"
        );
    }
}
