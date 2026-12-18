// SPDX-License-Identifier: Apache-2.0
//! Identity bindings projected from the service declaration. The service
//! compiler owns the rest of the declaration and the build it describes.

use super::session_receipt::{ServiceProductBinding, ServiceRoleBinding};
use super::*;
use crate::function_caller;
use registry_platform_config::public_function_access::{
    check_breg_profiles, scheduling_availability_scope,
};
use registry_platform_config::service_roles::{ServiceRoles, FORMAT};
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
    #[allow(dead_code)] // Page callers need no hosted machine credentials.
    page: Option<serde::de::IgnoredAny>,
    machine: Option<Machine>,
    coordinator: Option<Coordinator>,
    public: Option<Public>,
    // Session alone verifies webhook deliveries, so they need no hosted
    // machine credentials. The service compiler checks the declaration.
    webhook: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Machine {
    roles: Option<UniqueList<LocalId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coordinator {}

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
        scheduling: Option<&facts_file::IdentityFacts>,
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
                "scheduling" => BTreeSet::from([scheduling_availability_scope(
                    scheduling
                        .ok_or("Scheduling identity facts are required for public access.")?,
                    &names,
                    client_id,
                )
                .map_err(|error| error.to_string())?
                .to_owned()]),
                _ => return Err("Only BReg and Scheduling support public reads.".to_owned()),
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
                || callers.coordinator.is_some()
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
    let has_coordinator = declarations.values().any(|function| {
        function
            .callers
            .as_ref()
            .is_some_and(|callers| callers.coordinator.is_some())
    });
    let inventory = if service.root().pointer("/products").is_some()
        && (has_coordinator
            || declarations
                .values()
                .any(|function| function.as_service.is_some())
            || deployment
                .clients
                .iter()
                .any(|client| client.coordinator_project.is_some()))
    {
        service
            .decode_at::<BTreeMap<String, InventoryEntry>>("/products")
            .map_err(service_refusal)?
    } else {
        BTreeMap::new()
    };
    let mut coordinators = BTreeMap::new();
    let projects = inventory.get("coordinator");
    for (index, client) in deployment.clients.iter().enumerate() {
        let Some(project) = &client.coordinator_project else {
            continue;
        };
        let pointer = format!("/clients/{index}/coordinatorProject");
        if !projects.is_some_and(|entry| entry.projects.contains_key(project)) {
            findings.error(
                &pointer,
                "identity.deployment.unknown-coordinator-project",
                &format!("Coordinator project {project} is absent from service.yaml"),
                "Use a project declared under products.coordinator.projects.",
            );
        } else if coordinators.insert(project, client).is_some() {
            findings.error(
                &pointer,
                "identity.deployment.duplicate-coordinator-client",
                &format!("Coordinator project {project} has more than one caller client"),
                "Set coordinatorProject on exactly one client for this project.",
            );
        }
    }
    if has_coordinator {
        for project in projects.into_iter().flat_map(|entry| entry.projects.keys()) {
            if !coordinators.contains_key(project) {
                findings.error(
                    "/clients",
                    "identity.deployment.coordinator-client-required",
                    &format!("Coordinator project {project} has no caller client"),
                    "Set coordinatorProject on the client the project uses for function calls.",
                );
            }
        }
    }
    if !findings.found.is_empty() {
        return Err(refused(document, findings.found));
    }
    let has_function_identity = declarations.values().any(|function| {
        function.as_service.is_some()
            || function
                .callers
                .as_ref()
                .is_some_and(|callers| callers.machine.is_some() || callers.coordinator.is_some())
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
    if has_coordinator && projects.is_none_or(|entry| entry.projects.is_empty()) {
        service_error(
            "/products/coordinator/projects",
            "identity.deployment.no-coordinator-project",
            "a function admits Coordinator calls but the service declares no Coordinator project",
            "Declare a Coordinator project or remove callers.coordinator.",
        );
    }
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
                            if client.coordinator_project.is_some() && callers.coordinator.is_some()
                            {
                                findings.error("/clients", "identity.deployment.function-caller-overlap",
                                    "a client is both a named machine caller and a Coordinator caller of one function",
                                    "Use distinct clients for the two caller kinds.");
                            }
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
            if callers.coordinator.is_some() {
                bindings.scopes.insert(scope.clone());
                for client in coordinators.values() {
                    bindings
                        .clients
                        .entry(client.id.clone())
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
                    "List BReg or Scheduling under this function's asService.products.",
                );
            }
            for (index, product) in identity.products.iter().enumerate() {
                let at = format!("{pointer}/asService/products/{index}");
                let matching: Vec<_> = inventory
                    .keys()
                    .filter(|kind| match kind.as_str() {
                        "breg" => {
                            projects(kind).is_some_and(|projects| projects.contains_key(product))
                        }
                        "coordinator" | "evidence" => projects(kind).is_some_and(|projects| {
                            if projects.len() > 1 {
                                projects.contains_key(product)
                            } else {
                                kind.as_str() == product.as_str() && !projects.is_empty()
                            }
                        }),
                        _ => kind.as_str() == product.as_str(),
                    })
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
                if public && !matches!(kind.as_str(), "breg" | "scheduling") {
                    service_error(
                        &at,
                        "identity.deployment.public-function-authority",
                        "Only BReg and Scheduling support public reads.",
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
                    "breg" | "coordinator" | "evidence" => projects(kind)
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
                "a machine or Coordinator callable function requires publicOrigin",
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
            "Grant each machine or Coordinator client at most 32 function scopes.",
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
