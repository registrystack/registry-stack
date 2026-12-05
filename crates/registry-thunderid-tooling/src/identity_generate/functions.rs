// SPDX-License-Identifier: Apache-2.0
//! Identity bindings projected from the service declaration. The service
//! compiler owns the rest of the declaration and the build it describes.

use super::*;
use crate::function_caller;
use registry_platform_config::service_roles::{ServiceRoles, FORMAT};
#[cfg(any(feature = "function-call", test))]
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_yaml::{Expect, LocalId, Reader, UniqueList};
use serde::Deserialize;
#[cfg(any(feature = "function-call", test))]
use serde::Serialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FunctionDeclaration {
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
struct ServiceIdentity {
    role: LocalId,
    products: UniqueList<LocalId>,
}

#[derive(Deserialize)]
struct InventoryEntry {
    #[serde(default)]
    projects: BTreeMap<LocalId, serde::de::IgnoredAny>,
}

#[derive(Default)]
pub(super) struct FunctionBindings {
    pub(super) audience: Option<String>,
    pub(super) scopes: BTreeSet<String>,
    pub(super) caller: Option<String>,
    pub(super) clients: BTreeMap<String, BTreeSet<String>>,
    pub(super) roles: BTreeMap<String, (String, BTreeSet<String>)>,
}

impl FunctionBindings {
    pub(super) fn generated_clients(&self) -> impl Iterator<Item = &str> {
        self.caller
            .iter()
            .chain(self.roles.keys())
            .map(String::as_str)
    }
}

fn service_refusal(report: registry_platform_yaml::Report) -> ToolingError {
    ToolingError::FileRefused {
        what: "the service file",
        fix: "Correct the identity bindings in service.yaml.",
        report: Box::new(report),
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
    let mut bindings = FunctionBindings::default();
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
        {
            findings.error(
                "/clients",
                "identity.deployment.no-principals",
                "the file has no client, browser application or session application",
                "State at least one client, browser application or session application.",
            );
            return Err(refused(document, findings.found));
        }
        return Ok(bindings);
    }
    let id: LocalId = service
        .decode_at("/service/publicService")
        .map_err(service_refusal)?;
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
                let default = bindings
                    .caller
                    .get_or_insert_with(|| format!("{id}-functions-caller"));
                bindings
                    .clients
                    .entry(default.clone())
                    .or_default()
                    .insert(scope.clone());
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
            let (_, products) = bindings
                .roles
                .entry(format!("{id}-functions-{}", identity.role))
                .or_insert_with(|| (identity.role.as_str().to_owned(), BTreeSet::new()));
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
                if projects(kind).is_some_and(|projects| projects.len() > 1) {
                    service_error(&at, "identity.deployment.ambiguous-function-product",
                        "the identity generator accepts one facts document per product kind",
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
                products.insert((*kind).clone());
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
    format!("keys/{client}.jwks.json")
}

pub(super) fn signing_file(client: &str) -> String {
    format!("signing-{client}.jwk")
}

pub(super) fn signing_ref(client: &str) -> String {
    format!("secret:file/{}", signing_file(client))
}

pub(super) type PrivateFiles = BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>;

#[cfg(any(feature = "function-call", test))]
pub(super) fn prepare_keys(
    bindings: &FunctionBindings,
    jwks: &mut BTreeMap<String, Vec<u8>>,
) -> Result<PrivateFiles, ToolingError> {
    #[derive(Serialize)]
    struct Jwks {
        keys: [registry_platform_crypto::PublicJwk; 1],
    }
    #[derive(Serialize)]
    struct SigningKeyFile<'a> {
        #[serde(flatten)]
        public: registry_platform_crypto::PublicJwk,
        d: &'a str,
    }
    let failure = || ToolingError::InvalidRender {
        reason: "the function identity key could not be generated",
    };
    let mut private = BTreeMap::new();
    for client in bindings.generated_clients() {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).map_err(|_| failure())?;
        let public = serde_json::to_vec(&Jwks {
            keys: [key.public()],
        })
        .map_err(|_| failure())?;
        let path = jwks_file(client);
        if jwks.insert(path, public).is_some() {
            return Err(ToolingError::InvalidDescription {
                reason: "an authored JWKS uses a generated function key path",
            });
        }
        // PrivateJwk's ordinary serializer exposes only the public key.
        // Write the generated P-256 scalar directly into an erased buffer.
        let mut secret = zeroize::Zeroizing::new(Vec::with_capacity(512));
        let signing_key = SigningKeyFile {
            public: key.public(),
            d: key.d.as_deref().ok_or_else(failure)?,
        };
        serde_json::to_writer(&mut *secret, &signing_key).map_err(|_| failure())?;
        private.insert(format!("secrets/{}", signing_file(client)), secret);
    }
    Ok(private)
}
