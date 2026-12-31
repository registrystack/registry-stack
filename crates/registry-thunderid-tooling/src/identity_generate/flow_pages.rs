// SPDX-License-Identifier: Apache-2.0
//! Flow checks the service's page callers. Session names the resource and
//! the sign-ins that can reach it. No person credential leaves Session.

use super::*;
use registry_platform_config::{
    session_functions::ResourceUri,
    session_scopes::{PersonRole, ScopeToken},
};
use registry_platform_yaml::LocalId;

pub(super) const CLIENT: &str = "flow-pages";
pub(super) const PUBLIC_CONTEXT: &str = "secrets/flow/session-call-context.jwks.json";
pub(super) const PERMISSIONS: [&str; 3] = ["flow:start", "flow:read-own", "flow:read-result"];

fn invalid(message: &'static str) -> ToolingError {
    ToolingError::IdentityRefused {
        code: "identity.deployment.flow-pages",
        message,
        location: "session.yaml:/modules".to_owned(),
    }
}

fn module(runtime: &Value) -> Result<(usize, &Value), ToolingError> {
    let mut modules = runtime["modules"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, m)| m["product"] == "flow");
    let Some(found) = modules.next() else {
        return Err(invalid(
            "A flow has page callers. Add a Flow module with its audience to Session.",
        ));
    };
    if modules.next().is_some() {
        return Err(invalid(
            "Use one Flow module for the service's page callers.",
        ));
    }
    Ok(found)
}

/// The launcher stages these facts with the other products' inputs in its
/// private scratch directory. The host generates and holds the signing key.
pub fn facts(path: &Path, roles: &BTreeSet<LocalId>) -> Result<Vec<u8>, ToolingError> {
    let projection = session_exchange::read(Some(path))?;
    let runtime = projection
        .session_document
        .as_ref()
        .expect("a supplied runtime")
        .to_json_value();
    let (_, flow) = module(&runtime)?;
    let audience = flow["audience"]
        .as_str()
        .filter(|value| facts_file::valid_resource_uri(value))
        .ok_or_else(|| invalid("Give the Flow module its own absolute resource URI."))?;
    let mut profiles = vec![json!({"id":"page-calls","actorKind":"service","scopes":PERMISSIONS})];
    for role in roles {
        profiles
            .push(json!({"id":role,"actorKind":"human","scopes":[format!("flow:role:{role}")]}));
    }
    let bytes = serde_json::to_vec(&json!({
        "apiVersion": facts_file::API_VERSION,"kind": facts_file::KIND, "product":"flow",
        "issuer":runtime["issuer"]["id"],"audience":audience,
        "allowedClients":[CLIENT],"claims":{ "registry_actor_kind":"string" },
        "accessProfiles":profiles
    }))
    .expect("Flow facts serialize");
    facts_file::read("Flow page facts", &bytes)?;
    Ok(bytes)
}

/// The issuer's distinct service client signs in for the page calls. Role
/// permissions go only to users, including when two users share a sign-in.
pub(super) struct Pages {
    pub audience: String,
    pub roles: BTreeMap<LocalId, PersonRole>,
    sign_ins: BTreeSet<String>,
    native_clients: BTreeSet<String>,
    index: usize,
}

pub(super) fn bind_client(
    deployment: &IdentityDeployment,
    bindings: &mut functions::FunctionBindings,
) -> Result<(), ToolingError> {
    if deployment.clients.iter().any(|c| c.id == CLIENT)
        || deployment.browser_apps.iter().any(|app| app.id == CLIENT)
        || deployment.session_apps.iter().any(|app| app.id == CLIENT)
        || bindings.generated_clients().any(|id| id == CLIENT)
    {
        return Err(invalid("Flow page calls need a separate service client. The generated client id is already in use."));
    }
    bindings.page_client = Some(CLIENT.to_owned());
    Ok(())
}

pub(super) fn active(facts: &facts_file::IdentityFacts) -> bool {
    facts.product == "flow"
        && facts.access_profiles.iter().any(|p| {
            p.id == "page-calls"
                && p.actor_kind == Some(ActorKind::Service)
                && p.scopes == PERMISSIONS
        })
}

/// The page facts describe Session's client and the proofs of human roles.
/// Keep a supplied Flow document intact: its admission rules, scopes and
/// digest still govern every service client that the office has configured.
pub(super) fn separate(
    documents: &mut Vec<facts_file::IdentityFacts>,
) -> Result<Option<facts_file::IdentityFacts>, ToolingError> {
    let Some(index) = documents.iter().position(active) else {
        return Ok(None);
    };
    let page = &documents[index];
    let mut supplied = documents
        .iter()
        .enumerate()
        .filter(|(i, facts)| *i != index && facts.product == "flow");
    let Some((_, service)) = supplied.next() else {
        return Ok(None);
    };
    if active(service)
        || supplied.next().is_some()
        || service.audience != page.audience
        || service.issuer != page.issuer
    {
        return Err(invalid(
            "Supply one Flow facts file with the same issuer and audience as the Flow module.",
        ));
    }
    for profile in page
        .access_profiles
        .iter()
        .filter(|p| p.actor_kind == Some(ActorKind::Human))
    {
        if service.access_profiles.iter().any(|other| {
            other
                .scopes
                .iter()
                .any(|scope| profile.scopes.contains(scope))
        }) {
            return Err(ToolingError::IdentityRefused {
                code: "identity.deployment.role-scope-shared",
                message: "A service profile uses a permission that proves a person's role. Give the profile a different scope.",
                location: format!("Flow facts /accessProfiles ({})", profile.id),
            });
        }
    }
    Ok(Some(documents.remove(index)))
}

impl Pages {
    pub(super) fn read(
        product: &ProductFacts,
        projection: &Projection,
        deployment: &IdentityDeployment,
    ) -> Result<Self, ToolingError> {
        let runtime = projection
            .session_document
            .as_ref()
            .ok_or_else(|| invalid("Pass the Session runtime that declares the Flow module."))?
            .to_json_value();
        let (index, flow) = module(&runtime)?;
        if runtime.get("callContext").is_some()
            && !runtime["callContext"]["signingKeyRef"]
                .as_str()
                .is_some_and(|key| key.starts_with("secret:file/"))
        {
            return Err(ToolingError::IdentityRefused {
                code: "identity.deployment.flow-call-context",
                message: "Flow needs Session's signature. Set callContext.signingKeyRef to a dedicated file key.",
                location: "session.yaml:/callContext/signingKeyRef".to_owned(),
            });
        }
        if flow["directBrowserAccess"] == false {
            return Err(invalid(
                "A page caller needs a Flow module that admits direct browser calls.",
            ));
        }
        if flow["audience"] != product.audience
            || product.allowed_clients != Admission::Clients(vec![CLIENT.to_owned()])
        {
            return Err(invalid(
                "Generate the Flow page facts and Session settings together.",
            ));
        }
        let sign_ins = runtime["signIns"]
            .as_object()
            .ok_or_else(|| invalid("Declare a sign-in in Session."))?;
        let kinds = match flow.get("signIns") {
            Some(list) if list.as_array().is_some_and(Vec::is_empty) => {
                return Err(invalid("This Flow module admits no sign-in, but a flow has page callers. List the sign-ins that can use the page, or leave signIns out for all."));
            }
            Some(list) => serde_json::from_value::<BTreeSet<String>>(list.clone()).map_err(
                |_may_quote_sign_in| invalid("List the sign-in kinds that can reach Flow."),
            )?,
            None => sign_ins.keys().cloned().collect(),
        };
        if kinds.is_empty() || kinds.iter().any(|kind| !sign_ins.contains_key(kind)) {
            return Err(invalid(
                "Give the Flow module at least one declared sign-in.",
            ));
        }
        let mut native_clients = BTreeSet::new();
        for kind in &kinds {
            let input = &sign_ins[kind];
            if input.get("identityProvider").is_none() {
                let Some(client) = input["clientId"]
                    .as_str()
                    .filter(|id| deployment.session_apps.iter().any(|a| a.id == *id))
                else {
                    return Err(invalid(
                        "A native Flow sign-in needs a matching Session app in the deployment.",
                    ));
                };
                native_clients.insert(client.to_owned());
            }
        }
        let mut roles = BTreeMap::new();
        for profile in product
            .access_profiles
            .values()
            .filter(|p| p.id != "page-calls")
        {
            let name = LocalId::new(&profile.id)
                .map_err(|_invalid_role_id| invalid("Use a local role name."))?;
            let scope = format!("flow:role:{name}");
            if profile.actor_kind != Some(ActorKind::Human) || profile.scopes != [scope.as_str()] {
                return Err(invalid(
                    "Regenerate the Flow role permissions from the checked plan.",
                ));
            }
            roles.insert(
                name,
                PersonRole {
                    audience: ResourceUri::new(&product.audience).map_err(|_invalid_audience| {
                        invalid("Use an absolute resource URI for Flow.")
                    })?,
                    scope: ScopeToken::new(scope).map_err(|_invalid_role_scope| {
                        invalid("Use a role name that fits a Flow scope.")
                    })?,
                },
            );
        }
        Ok(Self {
            audience: product.audience.clone(),
            roles,
            sign_ins: kinds,
            native_clients,
            index,
        })
    }

    pub(super) fn admits(&self, client: &str) -> bool {
        self.native_clients.contains(client)
    }

    pub(super) fn admits_kind(&self, kind: &LocalId) -> bool {
        self.sign_ins.contains(kind.as_str())
    }

    pub(super) fn needs_role_token(&self, client: &str) -> bool {
        !self.roles.is_empty() && self.admits(client)
    }
}

pub(super) fn write_settings(
    projection: &Projection,
    pages: Option<&Pages>,
    receipt: &Value,
    roles: &BTreeMap<LocalId, PersonRole>,
    context: Option<&(registry_platform_config::SecretReference, Vec<u8>)>,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<Vec<String>, ToolingError> {
    let mut checks = Vec::new();
    let Some(document) = projection.session_document.as_ref() else {
        return Ok(checks);
    };
    if pages.is_none() && roles.is_empty() && projection.exchanges.is_empty() {
        return Ok(checks);
    }
    let mut runtime = document.to_json_value();
    if roles.is_empty() {
        runtime
            .as_object_mut()
            .expect("runtime object")
            .remove("personRoles");
    } else {
        runtime["personRoles"] = json!(roles);
    }
    for (kind, sign_in) in runtime["signIns"]
        .as_object_mut()
        .expect("checked sign-ins")
    {
        if sign_in.get("identityProvider").is_some() {
            let client = sign_in["productTokens"]["clientId"]
                .as_str()
                .ok_or_else(|| invalid("Set productTokens.clientId on each external sign-in."))?;
            let assigned = receipt["sessionExchangeClients"][client]["roles"]
                .as_array()
                .ok_or_else(|| invalid("Regenerate the Session exchange client roles."))?;
            if !assigned.is_empty() || sign_in.get("roles").is_some() {
                sign_in["roles"] = json!(assigned);
            }
            continue;
        }
        let id = sign_in["clientId"]
            .as_str()
            .ok_or_else(|| invalid("Set clientId for each native sign-in."))?
            .to_owned();
        let app = &receipt["sessionApps"][&id];
        let holds = |name: &LocalId, binding: &PersonRole| {
            if let Some(pages) = pages.filter(|p| p.roles.contains_key(name)) {
                return pages.sign_ins.contains(kind);
            }
            projection.reaches(&id, binding.audience.as_str())
                && app["roles"]
                    .as_array()
                    .is_some_and(|roles| roles.iter().any(|role| role == name.as_str()))
                && app["audiences"].as_array().is_some_and(|audiences| {
                    audiences.iter().any(|a| a == binding.audience.as_str())
                })
        };
        for (role, binding) in roles.iter().filter(|(name, binding)| holds(name, binding)) {
            if sign_in.get("scopes").is_none() {
                sign_in["scopes"] = json!([]);
            }
            let list = sign_in["scopes"]
                .as_array_mut()
                .ok_or_else(|| invalid("List the scopes for each native sign-in."))?;
            let scope = json!(binding.scope);
            if !list.contains(&scope) {
                list.push(scope);
            }
            if list.len() > 16 {
                return Err(ToolingError::IdentityRefused {
                    code: "identity.deployment.role-scope-limit",
                    message: "A sign-in can request at most 16 scopes. Use fewer permissions or separate sign-ins.",
                    location: format!("session.yaml:/signIns/{kind}/scopes ({role})"),
                });
            }
        }
    }
    if let Some(pages) = pages {
        let (reference, public) = context.ok_or(ToolingError::FunctionKeyHostRequired)?;
        runtime["callContext"]["signingKeyRef"] = json!(reference);
        files.insert(PUBLIC_CONTEXT.to_owned(), public.clone());
        let signing_key = &receipt["clients"][CLIENT]["signingKeyRef"];
        if !signing_key.is_string() {
            return Err(ToolingError::FunctionKeyHostRequired);
        }
        let flow = &mut runtime["modules"][pages.index];
        flow["signIns"] = json!(pages.sign_ins);
        flow["pageCalls"] =
            json!({"clientId":CLIENT,"signingKeyRef":signing_key,"scopes":PERMISSIONS});
        let scopes: BTreeMap<_, _> = PERMISSIONS
            .into_iter()
            .map(|name| (name, name.strip_prefix("flow:").unwrap()))
            .collect();
        let context = json!({
            "trustDomain":runtime["publicOrigin"],
            "jwksSource":{"type":"static","documentRef":"secret:file/session-call-context.jwks.json"}
        });
        serde_json::from_value::<registry_platform_config::CallContextVerifierConfig>(
            context.clone(),
        )
        .map_err(|_invalid_public_origin| {
            invalid("Use Session's canonical public origin as publicOrigin.")
        })?;
        let access = json!({
            "authentication":{"callContext":context},
            "clients":{(CLIENT):{"pageCalls":true,"scopes":scopes}}
        });
        if let Some(input) = &projection.flow_runtime {
            let copy = flow_runtime::complete(
                input.clone(),
                &access,
                &receipt["issuer"],
                &pages.audience,
                &mut checks,
            )?;
            files.insert("flow-runtime.yaml".to_owned(), yaml(&copy)?);
        }
        files.insert("flow-page-calls.yaml".to_owned(), yaml(&access)?);
    }
    files.insert("session.yaml".to_owned(), yaml(&runtime)?);
    Ok(checks)
}

fn yaml(document: &Value) -> Result<Vec<u8>, ToolingError> {
    serde_norway::to_string(document)
        .map(String::into_bytes)
        .map_err(|_may_quote_page_settings| ToolingError::InvalidRender {
            reason: "the generated page settings did not serialize",
        })
}
