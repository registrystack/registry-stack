// SPDX-License-Identifier: Apache-2.0
//! Identity bindings projected from the service declaration. The service
//! compiler owns the rest of the declaration and the build it describes.

use super::session_receipt::{ServiceProductBinding, ServiceRoleBinding};
use super::*;
use crate::function_caller;
use registry_platform_config::public_function_access::{
    booking_availability_scope, check_breg_profiles,
};
use registry_platform_config::service_roles::{ServiceRoles, FORMAT};
use registry_platform_config::session_functions::ResourceUri;
use registry_platform_config::session_scopes::{PersonRole, ScopeToken};
use registry_platform_yaml::{Expect, ExternalId, LocalId, Reader, UniqueList};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FunctionDeclaration {
    // The service compiler checks these members. They do not affect identity.
    #[serde(rename = "asCaller")]
    _as_caller: Option<serde::de::IgnoredAny>,
    #[serde(rename = "limits")]
    _limits: Option<serde::de::IgnoredAny>,
    #[serde(rename = "outbound")]
    _outbound: Option<serde::de::IgnoredAny>,
    #[serde(rename = "secrets")]
    _secrets: Option<serde::de::IgnoredAny>,
    #[serde(rename = "connections")]
    _connections: Option<serde::de::IgnoredAny>,
    #[serde(rename = "store")]
    _store: Option<serde::de::IgnoredAny>,
    callers: Option<Callers>,
    as_service: Option<ServiceIdentity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Callers {
    page: Option<NamedCallers>,
    machine: Option<NamedCallers>,
    public: Option<Public>,
    // Session alone verifies webhook deliveries, so they need no hosted
    // machine credentials. The service compiler checks the declaration.
    webhook: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedCallers {
    roles: Option<UniqueList<LocalId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Public {
    #[serde(rename = "browse")]
    _browse: Option<registry_platform_config::service_compiler::PublicBrowseApproval>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceIdentity {
    role: LocalId,
    products: UniqueList<LocalId>,
}

#[derive(Deserialize)]
struct InventoryEntry {
    #[serde(rename = "path")]
    _path: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    projects: BTreeMap<LocalId, serde::de::IgnoredAny>,
}

#[derive(Default)]
pub(super) struct FunctionBindings {
    pub(super) has_functions: bool,
    pub(super) page_roles: BTreeMap<LocalId, String>,
    pub(super) page_client: Option<String>,
    /// The service declares a function that is not public: Session signs a
    /// call context for every product such a function reaches.
    pub(super) has_signed_functions: bool,
    pub(super) audience: Option<String>,
    pub(super) scopes: BTreeSet<String>,
    pub(super) caller: Option<String>,
    pub(super) clients: BTreeMap<String, BTreeSet<String>>,
    pub(super) exchange_keys: BTreeMap<String, registry_platform_config::SecretReference>,
    pub(super) roles: BTreeMap<String, ServiceRole>,
    pub(super) public_breg_path: Option<PathBuf>,
}

pub(super) struct ServiceRole {
    pub(super) id: LocalId,
    pub(super) public: bool,
    /// One target per kind, matching the hosted facts input for the kind.
    pub(super) products: BTreeMap<String, ProductTarget>,
}

pub(super) struct ProductTarget {
    name: LocalId,
    project: Option<LocalId>,
}

impl ServiceRole {
    pub(super) fn check_public_authority(
        &self,
        client_id: &str,
        breg: Option<&Value>,
        booking: Option<&facts_file::IdentityFacts>,
        granted: &Granted<'_>,
    ) -> Result<(), String> {
        for kind in self.products.keys() {
            let profiles: Vec<_> = granted
                .iter()
                .filter(|(product, _)| *product == kind)
                .map(|(_, profile)| *profile)
                .collect();
            let names: Vec<_> = profiles.iter().map(|profile| profile.id.clone()).collect();
            let checked = match kind.as_str() {
                "breg" => check_breg_profiles(
                    breg.ok_or("BReg public access could not be verified for this project.")?,
                    &names,
                    client_id,
                )
                .map(|checked| checked.scopes)
                .map_err(|error| error.to_string())?,
                "booking" => BTreeSet::from([booking_availability_scope(
                    booking.ok_or("Booking identity facts are required for public access.")?,
                    &names,
                    client_id,
                )
                .map_err(|error| error.to_string())?
                .to_owned()]),
                _ => return Err("Only BReg and Booking support public reads.".to_owned()),
            };
            let scopes: BTreeSet<_> = profiles
                .iter()
                .flat_map(|profile| &profile.scopes)
                .collect();
            if profiles.iter().any(|profile| profile.exchange.is_some())
                || !checked.iter().eq(scopes)
            {
                return Err(format!(
                    "The {kind} identity facts differ from the checked public profile scopes."
                ));
            }
        }
        Ok(())
    }

    /// Keep the resolved product grants before permissions are grouped by audience.
    pub(super) fn receipt(
        &self,
        client_id: &str,
        facts: &MergedFacts,
        granted: &Granted<'_>,
    ) -> ServiceRoleBinding {
        let products = self
            .products
            .iter()
            .map(|(kind, target)| {
                let mut access_profiles = Vec::new();
                let mut scopes = BTreeSet::new();
                for (_, profile) in granted
                    .iter()
                    .filter(|(product, _)| *product == kind.as_str())
                {
                    access_profiles
                        .push(LocalId::new(profile.id.as_str()).expect("validated profile id"));
                    scopes.extend(profile.scopes.iter().cloned());
                }
                (
                    target.name.clone(),
                    ServiceProductBinding {
                        kind: LocalId::new(kind.as_str()).expect("matched product kind"),
                        project: target.project.clone(),
                        audience: facts.products[kind].audience.clone(),
                        access_profiles: UniqueList::new(access_profiles)
                            .expect("one entry per resolved profile"),
                        scopes: UniqueList::new(scopes.into_iter().collect())
                            .expect("distinct scopes on the product"),
                    },
                )
            })
            .collect();
        ServiceRoleBinding {
            client_id: ExternalId::new(client_id).expect("validated generated client id"),
            products,
        }
    }
}

impl FunctionBindings {
    pub(super) fn function_clients(&self) -> impl Iterator<Item = &str> {
        self.caller
            .iter()
            .chain(self.roles.keys())
            .chain(self.page_client.iter())
            .map(String::as_str)
    }

    pub(super) fn generated_clients(&self) -> impl Iterator<Item = &str> {
        self.function_clients()
            .chain(self.exchange_keys.keys().map(String::as_str))
    }
}

fn service_refusal(report: registry_platform_yaml::Report) -> ToolingError {
    ToolingError::FileRefused {
        what: "the service file",
        fix: "Correct the identity bindings in service.yaml.",
        report: Box::new(report),
    }
}

impl FunctionDeclaration {
    fn public(&self) -> bool {
        self.callers
            .as_ref()
            .is_some_and(|callers| callers.public.is_some())
    }
}

fn check_public_functions(
    service: &Document,
    declarations: &BTreeMap<LocalId, FunctionDeclaration>,
    deployment: &IdentityDeployment,
    document: &Document,
) -> Result<(), ToolingError> {
    let public_roles: BTreeSet<_> = declarations
        .values()
        .filter(|function| function.public())
        .filter_map(|function| {
            function
                .as_service
                .as_ref()
                .map(|identity| identity.role.as_str())
        })
        .collect();
    let mut errors = Vec::new();
    for (name, function) in declarations {
        let pointer = format!("/functions/{name}");
        if let Some(callers) = function.callers.as_ref().filter(|_| function.public()) {
            if callers.page.is_some()
                || callers.machine.is_some()
                || callers.webhook.is_some()
                || function.as_service.is_none()
                || service
                    .root()
                    .pointer(&format!("{pointer}/asCaller"))
                    .is_some()
            {
                errors.push(service.diagnostic_at_value(
                    Severity::Error,
                    "identity.deployment.invalid-function-role",
                    &format!("{pointer}/callers"),
                    "A public function needs its own service role and only the public caller.",
                    "Use callers.public and asService. Remove asCaller and the other callers.",
                ));
            }
        } else if function
            .as_service
            .as_ref()
            .is_some_and(|identity| public_roles.contains(identity.role.as_str()))
            || function
                .callers
                .as_ref()
                .and_then(|callers| callers.machine.as_ref())
                .and_then(|machine| machine.roles.as_ref())
                .is_some_and(|roles| roles.iter().any(|id| public_roles.contains(id.as_str())))
        {
            errors.push(service.diagnostic_at_value(
                Severity::Error,
                "identity.deployment.invalid-function-role",
                &pointer,
                "This function uses a role reserved for public functions.",
                "Use a different role for functions that require a caller's identity.",
            ));
        }
    }
    if !errors.is_empty() {
        return Err(service_refusal(service.report_with(errors)));
    }
    if public_roles.is_empty() {
        return Ok(());
    }
    let mut findings = Findings {
        document,
        found: Vec::new(),
    };
    let has_public_role = |roles: &[String]| {
        roles
            .iter()
            .any(|role| public_roles.contains(role.as_str()))
    };
    for (member, position) in [
        (
            "clients",
            deployment
                .clients
                .iter()
                .position(|client| has_public_role(&client.roles)),
        ),
        (
            "browserApps",
            deployment
                .browser_apps
                .iter()
                .position(|app| has_public_role(&app.roles)),
        ),
        (
            "sessionApps",
            deployment
                .session_apps
                .iter()
                .position(|app| has_public_role(&app.roles)),
        ),
        (
            "sessionExchangeClients",
            deployment
                .session_exchange_clients
                .iter()
                .position(|client| has_public_role(&client.roles)),
        ),
        (
            "users",
            deployment
                .users
                .iter()
                .position(|user| has_public_role(&user.roles)),
        ),
    ] {
        if let Some(index) = position {
            findings.error(
                &format!("/{member}/{index}/roles"),
                "identity.deployment.invalid-function-role",
                "This role belongs to the public function's generated client.",
                "Remove this role from the principal's assignments.",
            );
        }
    }
    if findings.found.is_empty() {
        Ok(())
    } else {
        Err(refused(document, findings.found))
    }
}

pub(super) fn bind(
    source: Source<'_>,
    deployment: &IdentityDeployment,
    document: &Document,
    roles: &ServiceRoles,
) -> Result<FunctionBindings, ToolingError> {
    let mut hook = registry_platform_config::AuthoredExpressions;
    let service = Reader::new(source.label)
        .with_hook(&mut hook)
        .read(source.bytes, &Expect::one(&FORMAT))
        .map_err(service_refusal)?;
    let declarations = if service.root().pointer("/functions").is_some() {
        service
            .decode_at::<BTreeMap<LocalId, FunctionDeclaration>>("/functions")
            .map_err(service_refusal)?
    } else {
        BTreeMap::new()
    };
    check_public_functions(&service, &declarations, deployment, document)?;
    let mut bindings = FunctionBindings {
        has_functions: !declarations.is_empty(),
        has_signed_functions: declarations.values().any(|function| !function.public()),
        ..FunctionBindings::default()
    };
    let mut findings = Findings {
        document,
        found: Vec::new(),
    };
    for (id, function) in &declarations {
        if let Some(roles) = function
            .callers
            .as_ref()
            .and_then(|callers| callers.page.as_ref())
            .and_then(|page| page.roles.as_ref())
        {
            for (index, role) in roles.iter().enumerate() {
                bindings
                    .page_roles
                    .entry(role.clone())
                    .or_insert_with(|| format!("/functions/{id}/callers/page/roles/{index}"));
            }
        }
    }
    let mut inventory = if service.root().pointer("/products").is_some()
        && declarations
            .values()
            .any(|function| function.as_service.is_some())
    {
        service
            .decode_at::<BTreeMap<String, InventoryEntry>>("/products")
            .map_err(service_refusal)?
    } else {
        BTreeMap::new()
    };
    // The inventory names this product by a member. Functions, roles and
    // identity facts use its product ID.
    if let Some(entry) = inventory.remove("documentGeneration") {
        inventory.insert("document-generation".to_owned(), entry);
    }
    let has_function_identity = declarations.values().any(|function| {
        function.as_service.is_some()
            || function
                .callers
                .as_ref()
                .is_some_and(|callers| callers.machine.is_some())
    });
    if !has_function_identity {
        if deployment.clients.is_empty()
            && deployment.browser_apps.is_empty()
            && deployment.session_apps.is_empty()
            && deployment.session_exchange_clients.is_empty()
        {
            findings.error(
                "/clients",
                "identity.deployment.no-principals",
                "the file has no client, browser application, session application or session exchange client",
                "State at least one client, browser application, session application or session exchange client.",
            );
            return Err(refused(document, findings.found));
        }
        return Ok(bindings);
    }
    let id: LocalId = service
        .decode_at("/service/publicService")
        .map_err(service_refusal)?;
    let default_caller = format!("{id}-functions-caller");
    if let Some(index) = deployment
        .clients
        .iter()
        .position(|client| client.id == default_caller)
    {
        findings.error(
            &format!("/clients/{index}/id"),
            "identity.deployment.function-client-id-collision",
            &format!("function client id {default_caller} is reserved for the generated default caller"),
            "Give the authored client a different id. The identity generator owns the default caller client.",
        );
        return Err(refused(document, findings.found));
    }
    let mut errors = Vec::new();
    let mut service_error = |pointer: &str, code: &str, message: &str, remedy: &str| {
        errors.push(service.diagnostic_at_value(Severity::Error, code, pointer, message, remedy));
    };
    for (function, declaration) in &declarations {
        let pointer = format!("/functions/{function}");
        if let Some(callers) = &declaration.callers {
            let scope = function_caller::scope(function);
            if let Some(machine) = &callers.machine {
                bindings.scopes.insert(scope.clone());
                if let Some(machine_roles) = &machine.roles {
                    for (index, role) in machine_roles.iter().enumerate() {
                        if !is_service_role(roles, role) {
                            service_error(
                                &format!("{pointer}/callers/machine/roles/{index}"),
                                "identity.deployment.invalid-function-role",
                                "a machine caller role must have actorKind service",
                                "Name a service role defined in service.yaml.",
                            );
                        }
                    }
                    for client in &deployment.clients {
                        if client
                            .roles
                            .iter()
                            .any(|role| machine_roles.iter().any(|id| id.as_str() == role))
                        {
                            bindings
                                .clients
                                .entry(client.id.clone())
                                .or_default()
                                .insert(scope.clone());
                        }
                    }
                } else {
                    let default = bindings
                        .caller
                        .get_or_insert_with(|| default_caller.clone());
                    bindings
                        .clients
                        .entry(default.clone())
                        .or_default()
                        .insert(scope.clone());
                }
            }
        }
        if let Some(identity) = &declaration.as_service {
            let public = declaration.public();
            let projects = |kind: &str| inventory.get(kind).map(|entry| &entry.projects);
            let valid_role = is_service_role(roles, &identity.role);
            if !valid_role {
                service_error(
                    &format!("{pointer}/asService/role"),
                    "identity.deployment.invalid-function-role",
                    "the function's own role must have actorKind service",
                    "Name a service role defined in service.yaml.",
                );
            }
            let role = bindings
                .roles
                .entry(format!("{id}-functions-{}", identity.role))
                .or_insert_with(|| ServiceRole {
                    id: identity.role.clone(),
                    public,
                    products: BTreeMap::new(),
                });
            if public && identity.products.is_empty() {
                service_error(
                    &format!("{pointer}/asService/products"),
                    "identity.deployment.public-function-authority",
                    "A public function needs at least one product.",
                    "List BReg or Booking under this function's asService.products.",
                );
            }
            for (index, product) in identity.products.iter().enumerate() {
                let at = format!("{pointer}/asService/products/{index}");
                // One Casework, Evidence or Flow project is named by its product,
                // also when Casework has a path and no project ID.
                let matching: Vec<_> = inventory
                    .iter()
                    .filter(
                        |(kind, entry)| match (kind.as_str(), entry.projects.len()) {
                            ("breg", _) | ("casework" | "evidence" | "flow", 2..) => {
                                entry.projects.contains_key(product)
                            }
                            ("evidence", 0) => false,
                            _ => kind.as_str() == product.as_str(),
                        },
                    )
                    .map(|(kind, _)| kind)
                    .collect();
                let [kind] = matching.as_slice() else {
                    service_error(
                        &at,
                        "identity.deployment.unknown-function-product",
                        "the function target does not name one declared product",
                        "Use a product reference declared in service.yaml.",
                    );
                    continue;
                };
                if public && !matches!(kind.as_str(), "breg" | "booking") {
                    service_error(
                        &at,
                        "identity.deployment.public-function-authority",
                        "Only BReg and Booking support public reads.",
                        "Remove the product from this function's asService.products.",
                    );
                    continue;
                }
                if projects(kind).is_some_and(|projects| projects.len() > 1) {
                    service_error(&at, "identity.deployment.ambiguous-function-product",
                        "a function's service identity reaches one project per product kind",
                        "Use a service with one project of this kind for hosted function identity generation.");
                    continue;
                }
                if valid_role
                    && !roles[identity.role.as_str()]
                        .access_profiles
                        .contains_key(*kind)
                {
                    service_error(
                        &at,
                        "identity.deployment.function-role-no-access-profile",
                        "the function's own role has no profile for this product",
                        "Give the role an access profile for the addressed product.",
                    );
                }
                let project = match kind.as_str() {
                    "breg" | "evidence" => projects(kind)
                        .and_then(|projects| projects.keys().next())
                        .cloned(),
                    _ => None,
                };
                if public && kind.as_str() == "breg" {
                    bindings.public_breg_path = Some(
                        service
                            .decode_at(&format!("/products/breg/projects/{product}/path"))
                            .map_err(service_refusal)?,
                    );
                }
                role.products.insert(
                    (*kind).clone(),
                    ProductTarget {
                        name: product.clone(),
                        project,
                    },
                );
            }
        }
    }
    if !errors.is_empty() {
        return Err(service_refusal(service.report_with(errors)));
    }
    if !bindings.scopes.is_empty() {
        bindings.audience = Some(function_caller::audience(&id));
        if deployment.public_origin.is_none() {
            findings.error(
                "/publicOrigin",
                "identity.deployment.public-origin-required",
                "a machine callable function requires publicOrigin",
                "Declare the service's public HTTPS origin.",
            );
        }
    }
    if bindings
        .clients
        .values()
        .any(|scopes| scopes.len() > MAXIMUM_PERMISSIONS_PER_SERVER)
    {
        findings.error(
            "/clients",
            "identity.deployment.too-many-function-scopes",
            "a caller would hold more than 32 scopes on the functions resource",
            "Grant each machine client at most 32 function scopes.",
        );
    }
    let known_clients: BTreeSet<_> = deployment
        .clients
        .iter()
        .map(|client| client.id.as_str())
        .chain(deployment.browser_apps.iter().map(|app| app.id.as_str()))
        .chain(deployment.session_apps.iter().map(|app| app.id.as_str()))
        .chain(
            deployment
                .session_exchange_clients
                .iter()
                .map(|client| client.id.as_str()),
        )
        .collect();
    let mut generated_clients = BTreeSet::new();
    for client in bindings.generated_clients() {
        if LocalId::new(client).is_err() {
            findings.error(
                "/clients",
                "identity.deployment.function-client-id-too-long",
                "a generated function client id exceeds the 64-byte identifier bound",
                "Shorten the service id or the function's service role id.",
            );
        } else if known_clients.contains(client) || !generated_clients.insert(client) {
            findings.error(
                "/clients",
                "identity.deployment.function-client-id-collision",
                &format!("generated function client id {client} is already in use"),
                "Give the authored client, session app or service role a distinct id.",
            );
        }
    }
    if !findings.found.is_empty() {
        return Err(refused(document, findings.found));
    }
    Ok(bindings)
}

/// A role may already have a permission that proves it. Only permissions
/// minted for page callers are additional grants on a user's issuer role.
pub(super) struct PersonRoles {
    pub(super) bindings: BTreeMap<LocalId, PersonRole>,
    issued: BTreeSet<LocalId>,
}

impl PersonRoles {
    pub(super) fn issued(&self) -> impl Iterator<Item = (&LocalId, &PersonRole)> {
        self.issued.iter().map(|name| (name, &self.bindings[name]))
    }
}

/// Prefer the Flow permission, then an exclusive permission on an audience
/// the sign-in reaches. A shared product profile never proves a role.
pub(super) fn person_roles(
    source: Source<'_>,
    roles: &ServiceRoles,
    facts: &MergedFacts,
    deployment: &IdentityDeployment,
    projection: &Projection,
    page_roles: &BTreeMap<LocalId, String>,
    mut bindings: BTreeMap<LocalId, PersonRole>,
) -> Result<PersonRoles, ToolingError> {
    let mut issued = bindings.keys().cloned().collect::<BTreeSet<_>>();
    let mut owners = BTreeMap::<_, BTreeSet<_>>::new();
    for (name, role) in roles
        .iter()
        .filter(|(_, role)| role.actor_kind == ActorKind::Human)
    {
        for (reference, profiles) in &role.access_profiles {
            let Some(product) = facts.products.get(reference) else {
                continue;
            };
            for id in profiles {
                let Some(profile) = product.access_profiles.get(id) else {
                    continue;
                };
                if profile.exchange.is_some() {
                    continue;
                }
                for scope in &profile.scopes {
                    if !PersonRole::standard_scope(scope) {
                        owners
                            .entry((product.audience.as_str(), scope.as_str()))
                            .or_default()
                            .insert(name.as_str());
                    }
                }
            }
        }
    }
    for (name, at) in page_roles {
        if bindings.contains_key(name) {
            continue;
        }
        let refuse = |code: &str, message: &str, action: &str| {
            let service = match Reader::new(source.label)
                .with_hook(&mut registry_platform_config::AuthoredExpressions)
                .read(source.bytes, &Expect::one(&FORMAT))
            {
                Ok(doc) => doc,
                Err(report) => return service_refusal(report),
            };
            service_refusal(service.report_with([service.diagnostic_at_value(
                Severity::Error,
                code,
                at,
                message,
                action,
            )]))
        };
        if !roles
            .get(name.as_str())
            .is_some_and(|r| r.actor_kind == ActorKind::Human)
        {
            return Err(refuse(
                "rstack.service.function-role-without-scope",
                &format!("A page caller needs a human role named {name}."),
                "Name a human role declared in service.yaml.",
            ));
        }
        let mut reachable = BTreeSet::new();
        for app in &deployment.session_apps {
            if !app.roles.iter().any(|id| id == name.as_str()) {
                continue;
            }
            for product in app.products.iter().filter_map(|id| facts.products.get(id)) {
                if projection.reaches(&app.id, &product.audience) {
                    reachable.insert(product.audience.as_str());
                }
            }
        }
        if reachable.is_empty()
            && deployment
                .session_exchange_clients
                .iter()
                .any(|client| client.roles.iter().any(|role| role == name.as_str()))
        {
            // The external sign-in itself proves this role. There is no
            // native permission to request or to put in personRoles.
            continue;
        }
        let existing = owners.iter().find_map(|(&(audience, scope), names)| {
            (names.len() == 1 && names.contains(name.as_str()) && reachable.contains(audience))
                .then_some((audience, scope))
        });
        let generated = format!("flow:role:{name}");
        let (audience, scope) = if let Some(existing) = existing {
            existing
        } else {
            if reachable.is_empty() {
                return Err(refuse("rstack.service.function-role-without-scope",
                    &format!("Nobody can call this function: no sign-in supplies the role {name}."),
                    "Assign the role to a Session app that reaches a product, or to the external sign-in's exchange client."));
            }
            let Some(audience) = reachable.into_iter().find(|audience| {
                !facts
                    .products
                    .values()
                    .filter(|p| p.audience == *audience)
                    .flat_map(|p| p.access_profiles.values())
                    .any(|profile| profile.scopes.contains(&generated))
            }) else {
                return Err(refuse("identity.deployment.role-scope-shared",
                    &format!("The permission {generated} is already used by a product on every available audience."),
                    "Use a different role name or a separate audience."));
            };
            issued.insert(name.clone());
            (audience, generated.as_str())
        };
        let (Ok(audience), Ok(scope)) = (ResourceUri::new(audience), ScopeToken::new(scope)) else {
            return Err(refuse(
                "rstack.service.function-role-without-scope",
                &format!("The audience or permission for {name} cannot be used by Session."),
                "Use a valid resource URI and a role name that fits a scope.",
            ));
        };
        bindings.insert(name.clone(), PersonRole { audience, scope });
    }
    Ok(PersonRoles { bindings, issued })
}

fn is_service_role(roles: &ServiceRoles, role: &LocalId) -> bool {
    roles
        .get(role.as_str())
        .is_some_and(|role| role.actor_kind == ActorKind::Service)
}

pub(super) fn jwks_file(client: &str) -> String {
    if LocalId::new(client).is_ok() {
        format!("keys/{client}.jwks.json")
    } else {
        let id = local::derived_uuid(&format!("identity-exchange-key:{client}"));
        format!("keys/{id}.jwks.json")
    }
}

pub(super) fn signing_directory(bindings: &FunctionBindings, client: &str) -> &'static str {
    if bindings.caller.as_deref() == Some(client) {
        "secrets/caller"
    } else {
        "secrets/session"
    }
}

pub(super) type PrivateFiles = BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>;
