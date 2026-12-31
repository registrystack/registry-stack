// SPDX-License-Identifier: Apache-2.0
//! The issuer-facing subset of the Session runtime file. Session owns the
//! runtime schema and checks the configuration before opening a listener.

use super::session_receipt::{ServiceProductBinding, SessionExchangeClient as ExchangeReceipt};
use super::*;
use registry_platform_config::{
    service_roles::ServiceRoles, session_scopes::ProductTokenScopes, SecretProvider,
    SecretReference,
};
use registry_platform_yaml::{
    ApiVersion, Document, EnvelopeRule, Expect, ExternalId, FormatSpec, LocalId, Reader,
    RemovedKey, Severity, UniqueList,
};
use serde::Deserialize;

/// Whether the pinned ThunderID release enforces per-client, per-provider and
/// per-audience scope grants on RFC 8693 external ID token exchange.
///
/// Remains `false` on ThunderID 1.0.3 until real-container integration tests
/// prove enforcement of every out-of-grant refusal.
pub(crate) const PINNED_ISSUER_ENFORCES_EXCHANGE_GRANTS: bool = false;

const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "PlatformSessionRuntimeConfig",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    // Refuse the retired caller before the projection skips non-public callers.
    removed_keys: &[RemovedKey {
        pointer: "/functions/entries/*/callers/coordinator",
        replacement: "Coordinator is retired. Keep existing cases on their original installation.",
    }],
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Runtime {
    issuer: Issuer,
    person_audience: Option<String>,
    #[serde(default)]
    modules: Vec<Module>,
    sign_ins: BTreeMap<LocalId, SignIn>,
    #[serde(default)]
    session: Session,
    functions: Option<Functions>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Functions {
    #[serde(default)]
    service_identities: Vec<registry_platform_config::session_functions::ServiceIdentity>,
    #[serde(default)]
    entries: BTreeMap<LocalId, Function>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Function {
    #[serde(default)]
    as_caller: Vec<Reach>,
    as_service: Option<ServiceReach>,
    #[serde(default)]
    callers: Callers,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Default, Deserialize)]
struct Callers {
    public: Option<serde::de::IgnoredAny>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct ServiceReach {
    products: Vec<Reach>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Reach {
    module: String,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Issuer {
    id: String,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignIn {
    client_id: String,
    roles: Option<UniqueList<LocalId>>,
    client_signing_key_ref: Option<SecretReference>,
    identity_provider: Option<IdentityProvider>,
    product_tokens: Option<ProductTokens>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct IdentityProvider {
    id: String,
    jwks: String,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProductTokens {
    client_id: ExternalId,
    signing_key_ref: SecretReference,
    scopes: ProductTokenScopes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Module {
    id: Option<String>,
    product: Option<String>,
    audience: String,
    sign_ins: Option<UniqueList<LocalId>>,
    source_reads: Option<SourceReads>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceReads {
    source_audience: String,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    absolute_lifetime_seconds: Option<u32>,
    #[serde(flatten)]
    _other: BTreeMap<String, serde::de::IgnoredAny>,
}

pub(super) struct Exchange {
    kind: LocalId,
    provider_id: String,
    provider_jwks: String,
    trusted_audience: String,
    pub(super) client_id: ExternalId,
    pub(super) signing_key_ref: SecretReference,
    scopes: ProductTokenScopes,
    audiences: BTreeSet<String>,
    lifetime_seconds: u32,
}

/// A product a function that is not public reaches, by the kind and audience
/// of the module it reaches it through. Session signs a call context for it.
pub(super) struct Destination {
    pointer: String,
    module: String,
    product: String,
    audience: String,
}

#[derive(Default)]
pub(crate) struct Projection {
    pub(super) exchanges: Vec<Exchange>,
    destinations: Vec<Destination>,
    native_audiences: BTreeMap<String, BTreeSet<String>>,
    pub(super) issuer: Option<String>,
    pub(super) session_document: Option<Document>,
    pub(super) flow_runtime: Option<Value>,
    pub(super) runtime_digest: Option<String>,
    // Only the offline check can defer pairing. Generation always requires it.
    pub(super) check_without_runtime: bool,
    /// The offline check has no runtime, and the service declares a function
    /// that is not public, so the products it reaches were not judged.
    pub(crate) functions_not_checked: bool,
}

fn invalid(code: &'static str, message: &'static str, kind: &str) -> ToolingError {
    ToolingError::IdentityRefused {
        code,
        message,
        location: format!("Session runtime /signIns/{kind}"),
    }
}

pub(super) fn read(path: Option<&Path>) -> Result<Projection, ToolingError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let Some(path) = path else {
        return Ok(Projection::default());
    };
    let unavailable = |_| ToolingError::Filesystem {
        reason: "the Session runtime file must be readable and bounded",
    };
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
        .map_err(unavailable)?;
    let metadata = file.metadata().map_err(unavailable)?;
    let mut bytes = Vec::new();
    if metadata.is_file() && metadata.len() <= MAXIMUM_INPUT_BYTES {
        file.take(MAXIMUM_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        if bytes.len() as u64 <= MAXIMUM_INPUT_BYTES {
            return project(Some(Source {
                label: &path.display().to_string(),
                bytes: &bytes,
            }));
        }
    }
    Err(ToolingError::Filesystem {
        reason: "the Session runtime file must be a bounded regular file",
    })
}

pub(super) fn project(source: Option<Source<'_>>) -> Result<Projection, ToolingError> {
    let Some(source) = source else {
        return Ok(Projection::default());
    };
    let refusal = |report| ToolingError::FileRefused {
        what: "the Session runtime file",
        fix: "Correct the Session runtime configuration before generating the issuer.",
        report: Box::new(report),
    };
    let document = Reader::new(source.label)
        .read(source.bytes, &Expect::one(&FORMAT))
        .map_err(refusal)?;
    let runtime: Runtime = document.decode_at("").map_err(refusal)?;
    for (index, module) in runtime.modules.iter().enumerate() {
        if module.product.as_deref() == Some("coordinator") {
            let diagnostic = document.diagnostic_at_value(
                Severity::Error,
                "config.invalid-value",
                &format!("/modules/{index}/product"),
                "Coordinator is retired.",
                "Keep existing cases on their original installation. Remove the retired module from new configurations.",
            );
            return Err(refusal(document.report_with([diagnostic])));
        }
    }
    let mut connections = BTreeSet::new();
    let service_identities = runtime
        .functions
        .iter()
        .flat_map(|functions| &functions.service_identities);
    let mut clients: BTreeSet<_> = runtime
        .sign_ins
        .values()
        .filter(|kind| kind.identity_provider.is_none())
        .map(|kind| kind.client_id.as_str())
        .chain(
            service_identities
                .clone()
                .map(|identity| identity.client_id.as_str()),
        )
        .collect();
    let mut keys: BTreeSet<_> = runtime
        .sign_ins
        .values()
        .filter_map(|kind| kind.client_signing_key_ref.as_ref())
        .chain(service_identities.map(|identity| &identity.signing_key_ref))
        .collect();
    let mut result = Projection::default();
    for (kind, sign_in) in &runtime.sign_ins {
        let at = kind.as_str();
        let (provider, tokens) = match (&sign_in.identity_provider, &sign_in.product_tokens) {
            (Some(provider), Some(tokens)) => (provider, tokens),
            (None, None) => {
                if sign_in.roles.is_some() {
                    return Err(invalid(
                        "identity.session.native-sign-in-roles",
                        "remove roles from native sign-ins; each person proves them by permission",
                        at,
                    ));
                }
                let audiences = result
                    .native_audiences
                    .entry(sign_in.client_id.clone())
                    .or_default();
                for module in &runtime.modules {
                    if !module.admits(kind) {
                        continue;
                    }
                    for audience in module.audiences() {
                        if audience == "person" {
                            audiences.extend(runtime.person_audience.iter().cloned());
                        } else {
                            audiences.insert(audience.clone());
                        }
                    }
                }
                continue;
            }
            _ => {
                return Err(invalid(
                    "identity.session.exchange-pair",
                    "a sign-in must declare identityProvider and productTokens together",
                    at,
                ))
            }
        };
        if provider.id == runtime.issuer.id || sign_in.client_id == runtime.issuer.id {
            return Err(invalid("identity.session.reserved-issuer",
                "the Session issuer identifier is reserved and cannot name an external provider or its client", at));
        }
        if !https_url(&provider.id)
            || !https_url(&provider.jwks)
            || !valid_client_id(&sign_in.client_id)
            || !valid_client_id(tokens.client_id.as_str())
        {
            return Err(invalid("identity.session.invalid-provider",
                "the external provider must have HTTPS issuer and JWKS URLs and a valid client identifier", at));
        }
        if !connections.insert(&provider.id) {
            return Err(invalid(
                "identity.session.duplicate-provider",
                "an identity provider issuer may be used by only one exchange connection",
                at,
            ));
        }
        if !clients.insert(tokens.client_id.as_str()) {
            return Err(invalid(
                "identity.session.client-collision",
                "the product token client identifier is already in use",
                at,
            ));
        }
        if tokens.signing_key_ref.provider() != SecretProvider::File
            || !keys.insert(&tokens.signing_key_ref)
        {
            return Err(invalid(
                "identity.session.signing-key",
                "each product token client requires its own secret:file signing key reference",
                at,
            ));
        }
        let mut audiences = BTreeSet::new();
        for module in &runtime.modules {
            if !module.admits(kind) {
                continue;
            }
            for audience in module.audiences() {
                let resource = if audience == "person" {
                    runtime.person_audience.as_deref().ok_or_else(|| {
                        invalid(
                            "identity.session.missing-person-audience",
                            "a module uses person without a personAudience declaration",
                            at,
                        )
                    })?
                } else {
                    audience.as_str()
                };
                if !registry_platform_config::identity_facts::valid_resource_uri(resource) {
                    return Err(invalid(
                        "identity.session.invalid-resource",
                        "the module audience must be an absolute resource URI",
                        at,
                    ));
                }
                audiences.insert(resource.to_owned());
            }
        }
        let reaches_flow = runtime
            .modules
            .iter()
            .any(|module| module.product.as_deref() == Some("flow") && module.admits_kind(kind));
        if (audiences.is_empty() && !reaches_flow) || audiences.len() > 4 {
            return Err(invalid(
                "identity.session.audience-count",
                "an external sign-in kind must reach one to four distinct module audiences",
                at,
            ));
        }
        let lifetime_seconds = runtime.session.absolute_lifetime_seconds.unwrap_or(28_800);
        if !(300..=86_400).contains(&lifetime_seconds) {
            return Err(invalid(
                "identity.session.invalid-lifetime",
                "Session absoluteLifetimeSeconds must be between 300 and 86400",
                at,
            ));
        }
        result.exchanges.push(Exchange {
            kind: kind.clone(),
            provider_id: provider.id.clone(),
            provider_jwks: provider.jwks.clone(),
            trusted_audience: sign_in.client_id.clone(),
            client_id: tokens.client_id.clone(),
            signing_key_ref: tokens.signing_key_ref.clone(),
            scopes: tokens.scopes.clone(),
            audiences,
            lifetime_seconds: lifetime_seconds.min(3600),
        });
    }
    // Session refuses a reach whose module is absent, has no product, or
    // uses the person audience without declaring it; this check skips one.
    for (id, function) in runtime
        .functions
        .iter()
        .flat_map(|functions| &functions.entries)
        .filter(|(_, function)| function.callers.public.is_none())
    {
        let reaches = function
            .as_caller
            .iter()
            .enumerate()
            .map(|(position, reach)| (format!("asCaller/{position}"), reach))
            .chain(function.as_service.iter().flat_map(|service| {
                service
                    .products
                    .iter()
                    .enumerate()
                    .map(|(position, reach)| (format!("asService/products/{position}"), reach))
            }));
        for (at, reach) in reaches {
            let Some(module) = runtime
                .modules
                .iter()
                .find(|module| module.id.as_ref() == Some(&reach.module))
            else {
                continue;
            };
            let audience = if module.audience == "person" {
                runtime.person_audience.as_ref()
            } else {
                Some(&module.audience)
            };
            if let (Some(product), Some(audience)) = (&module.product, audience) {
                result.destinations.push(Destination {
                    pointer: format!("/functions/entries/{}/{at}", id.as_str()),
                    module: reach.module.clone(),
                    product: product.clone(),
                    audience: audience.clone(),
                });
            }
        }
    }
    result.issuer = Some(runtime.issuer.id);
    result.session_document = Some(document);
    result.runtime_digest = Some(digest_of(source.bytes));
    Ok(result)
}

impl Module {
    fn admits(&self, kind: &LocalId) -> bool {
        self.product.as_deref() != Some("flow") && self.admits_kind(kind)
    }

    fn admits_kind(&self, kind: &LocalId) -> bool {
        self.sign_ins
            .as_ref()
            .is_none_or(|kinds| kinds.iter().any(|allowed| allowed == kind))
    }

    fn audiences(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.audience)
            .chain(self.source_reads.iter().map(|reads| &reads.source_audience))
    }
}

impl Projection {
    pub(super) fn reaches(&self, client: &str, audience: &str) -> bool {
        self.session_document.is_none()
            || self
                .native_audiences
                .get(client)
                .is_some_and(|audiences| audiences.contains(audience))
    }

    pub(super) fn bind_keys(
        &self,
        deployment: &IdentityDeployment,
        bindings: &mut functions::FunctionBindings,
    ) -> Result<(), ToolingError> {
        let ids: BTreeSet<_> = deployment
            .clients
            .iter()
            .map(|client| client.id.as_str())
            .chain(deployment.browser_apps.iter().map(|app| app.id.as_str()))
            .chain(deployment.session_apps.iter().map(|app| app.id.as_str()))
            .chain(bindings.generated_clients())
            .collect();
        for exchange in &self.exchanges {
            if ids.contains(exchange.client_id.as_str()) {
                return Err(invalid(
                    "identity.session.client-collision",
                    "the product token client identifier is already in use",
                    exchange.kind.as_str(),
                ));
            }
        }
        bindings
            .exchange_keys
            .extend(self.exchanges.iter().map(|exchange| {
                (
                    exchange.client_id.as_str().to_owned(),
                    exchange.signing_key_ref.clone(),
                )
            }));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply(
        &self,
        deployment: &IdentityDeployment,
        pages: Option<&flow_pages::Pages>,
        service_roles: &ServiceRoles,
        facts: &MergedFacts,
        inputs: &Inputs<'_>,
        findings: &mut Findings<'_>,
        description: &mut crate::description::IssuerDescription,
        identities: &mut BTreeMap<String, Value>,
        enforces_exchange_grants: bool,
    ) -> Result<(BTreeMap<ExternalId, ExchangeReceipt>, Vec<String>), ToolingError> {
        if self
            .issuer
            .as_deref()
            .is_some_and(|session| session != facts.issuer)
        {
            return Err(ToolingError::IdentityRefused {
                code: "identity.session.issuer-mismatch",
                message: "the Session product token issuer must equal the products' issuer",
                location: "Session runtime /issuer/id".to_owned(),
            });
        }
        let session_error = |findings: &mut Findings<'_>,
                             pointer: &str,
                             code: &str,
                             message: &str,
                             action: &str| {
            if let Some(document) = &self.session_document {
                findings.found.push(document.diagnostic_at_value(
                    Severity::Error,
                    code,
                    pointer,
                    message,
                    action,
                ));
            } else {
                findings
                    .found
                    .push(Diagnostic::error(code, pointer, message, action));
            }
        };

        // Each product instance a signed function reaches verifies the call
        // context under keys of its own, judged once at its first reach.
        // Keys its facts writer did not compare are no finding. An instance no
        // facts document states has no verifier either, named by its module.
        let mut judged = BTreeSet::new();
        for destination in &self.destinations {
            if !judged.insert((&destination.product, &destination.audience)) {
                continue;
            }
            let Some((reference, product)) = facts.products.iter().find(|(_, product)| {
                product.product == destination.product && product.audience == destination.audience
            }) else {
                session_error(
                    findings,
                    &destination.pointer,
                    "identity.session.call-context-verifier-missing",
                    &format!(
                        "the function reaches module {}, whose product no identity facts document states in its audience",
                        destination.module
                    ),
                    &format!(
                        "Supply the identity facts of the {} product at {}.",
                        destination.product, destination.audience
                    ),
                );
                continue;
            };
            match &product.call_context {
                None => session_error(
                    findings,
                    &destination.pointer,
                    "identity.session.call-context-verifier-missing",
                    &format!(
                        "the function reaches {reference}, whose identity facts state no call context verifier"
                    ),
                    "Configure authentication.callContext in the product, then regenerate its identity facts.",
                ),
                Some(facts_file::CallContextFacts::Reused { issuer_id, kid }) => session_error(
                    findings,
                    &destination.pointer,
                    "identity.session.call-context-key-reused",
                    &format!(
                        "the function reaches {reference}, whose issuer entry {issuer_id} holds {}",
                        kid.as_ref().map_or_else(
                            || "a call context key".to_owned(),
                            |kid| format!("the call context key {kid}")
                        )
                    ),
                    "Give Session a call context key of its own, then regenerate the product's identity facts.",
                ),
                Some(facts_file::CallContextFacts::ComparedClean {} | facts_file::CallContextFacts::NotCompared {}) => {}
            }
        }

        // Step 1: Pairing. Every external kind matches one deployment entry,
        // and every deployment entry matches one external kind.
        let mut unpaired: BTreeMap<&str, (usize, &deployment_file::SessionExchangeClient)> =
            deployment
                .session_exchange_clients
                .iter()
                .enumerate()
                .map(|(index, entry)| (entry.id.as_str(), (index, entry)))
                .collect();
        let mut pairs = Vec::new();
        for exchange in &self.exchanges {
            if let Some((index, entry)) = unpaired.remove(exchange.client_id.as_str()) {
                pairs.push((index, entry, Some(exchange)));
            } else {
                session_error(
                    findings,
                    &format!("/signIns/{}/productTokens/clientId", exchange.kind.as_str()),
                    "identity.session.exchange-grant-missing",
                    "the external sign-in kind's exchange client has no sessionExchangeClients entry",
                    "Add a sessionExchangeClients entry with this client id, its identity provider, the products it reaches and its roles.",
                );
            }
        }
        for (index, entry) in deployment.session_exchange_clients.iter().enumerate() {
            if self.check_without_runtime {
                pairs.push((index, entry, None));
            } else if unpaired.contains_key(entry.id.as_str()) {
                findings.error(
                    &format!("/sessionExchangeClients/{index}/id"),
                    "identity.session.exchange-grant-unused",
                    "no external sign-in kind uses this exchange client",
                    "Remove the entry or set productTokens.clientId to its id.",
                );
            }
        }

        let seed = description.session.id.clone();
        let mut receipts = BTreeMap::new();
        let mut report_lines = Vec::new();

        for (index, entry, exchange) in pairs {
            let pointer = format!("/sessionExchangeClients/{index}");
            let findings_before = findings.found.len();

            // Step 2: Provider agreement.
            if exchange.is_some_and(|exchange| entry.identity_provider != exchange.provider_id) {
                findings.error(
                    &format!("{pointer}/identityProvider"),
                    "identity.session.exchange-grant-provider",
                    "the identity provider differs from the one the exchange client's grant names",
                    "Make identityProvider equal the sign-in kind's identityProvider.id.",
                );
            }

            // Step 3: Product resolution, admission, and audience agreement.
            let mut product_audiences = BTreeSet::new();
            let mut all_products_known = true;
            for (position, name) in entry.products.iter().enumerate() {
                let Some(product) = facts.products.get(name) else {
                    all_products_known = false;
                    findings.error(
                        &format!("{pointer}/products/{position}"),
                        "identity.deployment.unknown-product",
                        "the session exchange client names a product no identity facts document describes",
                        "Supply the product's identity facts, or name another product.",
                    );
                    continue;
                };
                if let Some(page) = pages.filter(|_| name == "flow") {
                    if !exchange.is_some_and(|e| page.admits_kind(&e.kind)) {
                        findings.error(
                            &format!("{pointer}/products/{position}"),
                            "identity.deployment.client-not-admitted",
                            "The Flow module does not admit this sign-in.",
                            "List the sign-in on the Flow module or remove flow from its products.",
                        );
                    }
                    // Flow accepts Session's page client. This sign-in
                    // never exchanges an identity token for a Flow token.
                    continue;
                }
                if !product.allowed_clients.admits(&entry.id) {
                    findings.error(
                        &format!("{pointer}/products/{position}"),
                        "identity.deployment.client-not-admitted",
                        "the product does not admit the session exchange client",
                        "Admit the client in the product's configuration and regenerate its facts, or remove the product.",
                    );
                }
                product_audiences.insert(product.audience.clone());
            }
            if all_products_known
                && exchange.is_some_and(|exchange| exchange.audiences != product_audiences)
            {
                findings.error(
                    &format!("{pointer}/products"),
                    "identity.session.exchange-grant-audience",
                    "the sign-in kind's audiences differ from the audiences of the granted products",
                    "List exactly the products whose audiences the kind reaches.",
                );
            }
            let listed_products: BTreeSet<&str> =
                entry.products.iter().map(String::as_str).collect();
            for (product_name, product_facts) in &facts.products {
                if listed_products.contains(product_name.as_str())
                    || product_facts.delegating_clients.contains(&entry.id)
                    || !product_facts.allowed_clients.admits(&entry.id)
                {
                    continue;
                }
                findings.error(
                    &pointer,
                    "identity.deployment.delegating-client-not-allowed",
                    &format!(
                        "exchange-capable client {} is admitted by allowedClients of {}, which does not declare delegation for this client",
                        entry.id, product_name
                    ),
                    "Remove the client from that product's allowedClients (or list explicit allowedClients instead of unrestricted), or add the product to this session exchange client.",
                );
            }

            // Step 4: Roles (human only, no issuer-set claims, listed products,
            // admitted client, no exchange profiles).
            let role_violates_exchange_rule = entry.roles.iter().any(|role_id| {
                service_roles.get(role_id).is_some_and(|role| {
                    role.actor_kind != ActorKind::Human || !role.claims.is_empty()
                })
            });
            if role_violates_exchange_rule {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.session.exchange-role",
                    "a role granted to an external sign-in must have actorKind human and require no issuer-set claims",
                    "Grant a human role without claims.",
                );
            }
            let assignment = (!entry.roles.is_empty() && !role_violates_exchange_rule)
                .then(|| {
                    assign_roles(service_roles, &entry.roles).map_or_else(
                        |error| {
                            findings.error(
                                &format!("{pointer}/roles"),
                                "identity.deployment.invalid-role-assignment",
                                &error.to_string(),
                                "Assign compatible roles declared in service.yaml.",
                            );
                            None
                        },
                        Some,
                    )
                })
                .flatten();
            for product in assignment.iter().flat_map(|role| role.profiles.keys()) {
                if *product == "flow" && pages.is_some() {
                    findings.error(
                        &format!("{pointer}/roles"),
                        "identity.deployment.client-not-admitted",
                        "Only Session's page client calls Flow for a person.",
                        "Name the role in the page caller without giving it a Flow access profile.",
                    );
                }
                if !entry.products.iter().any(|listed| listed == product) {
                    findings.error(
                        &format!("{pointer}/roles"),
                        "identity.deployment.grant-outside-products",
                        "the grant names a product the session exchange client does not list, so its tokens never reach it",
                        "List the product in the session exchange client's products, or remove the grant.",
                    );
                }
            }
            let reaching = |_: &str| vec![entry.id.clone()];
            let mut granted =
                resolve_profiles(findings, facts, &pointer, assignment.as_ref(), &reaching);
            if !granted.is_empty() {
                check_required_actor_kind(findings, &pointer, &granted, ActorKind::Human.as_str());
            }
            if granted
                .iter()
                .any(|(_, profile)| profile.exchange.is_some())
            {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.deployment.exchange-not-interactive",
                    "an exchange profile cannot be granted to a Session exchange client",
                    "Grant exchange profiles to a machine client.",
                );
            }

            // With the pinned issuer an explicitly scope-free exchange can
            // identify a person for a page without granting product access.
            // Keep the checked human roles for Session alone. A request for
            // even one product permission still faces the full grant checks.
            if !enforces_exchange_grants
                && exchange.is_some_and(|exchange| {
                    exchange.audiences.iter().all(|audience| {
                        exchange
                            .scopes
                            .for_audience(audience)
                            .is_some_and(<[_]>::is_empty)
                    })
                })
            {
                granted.clear();
            }

            // Step 5: Scopes agreement per audience.
            let mut granted_scopes_by_audience: BTreeMap<String, BTreeSet<String>> = exchange
                .into_iter()
                .flat_map(|exchange| &exchange.audiences)
                .map(|audience| (audience.clone(), BTreeSet::new()))
                .collect();
            for (product, profile) in &granted {
                if profile.exchange.is_some() {
                    continue;
                }
                if let Some(product_facts) = facts.products.get(*product) {
                    granted_scopes_by_audience
                        .entry(product_facts.audience.clone())
                        .or_default()
                        .extend(profile.scopes.iter().cloned());
                }
            }
            if let Some(exchange) = exchange {
                let at = exchange.kind.as_str();
                let admitted_list: Vec<&str> =
                    exchange.audiences.iter().map(String::as_str).collect();
                let mut scopes_differ = !exchange
                    .scopes
                    .audience_mismatches(&admitted_list)
                    .is_empty();
                if exchange.audiences.is_empty()
                    && matches!(&exchange.scopes, ProductTokenScopes::All(list) if !list.as_slice().is_empty())
                {
                    scopes_differ = true;
                }
                for audience in &exchange.audiences {
                    let requested: Option<BTreeSet<String>> = exchange
                        .scopes
                        .for_audience(audience)
                        .map(|list| list.iter().map(|token| token.as_str().to_owned()).collect());
                    let expected = granted_scopes_by_audience.get(audience);
                    if requested.as_ref() != expected {
                        scopes_differ = true;
                    }
                }
                if scopes_differ {
                    session_error(
                        findings,
                        &format!("/signIns/{at}/productTokens/scopes"),
                        "identity.session.exchange-grant-scopes",
                        "the requested scopes for this audience differ from the scopes of the granted access profiles",
                        "Request exactly the granted profiles' scopes for this audience, or change the roles.",
                    );
                }
            }

            // Step 7: Capability hold on pinned issuer.
            let has_granted_scopes = granted_scopes_by_audience
                .values()
                .any(|scopes| !scopes.is_empty());
            if !enforces_exchange_grants && has_granted_scopes {
                findings.error(
                    &format!("{pointer}/roles"),
                    "identity.session.exchange-grant-unenforced",
                    "the pinned ThunderID does not enforce scoped grants for external sign-ins",
                    "Set roles to [] and every requested scope list to []. For an action that needs a scope, call it from a page function with an asService role. That function must then check which person may reach which record.",
                );
            }

            let Some(exchange) = exchange else {
                // Even without a runtime, each scope-free audience needs a resource server.
                for audience in &product_audiences {
                    local::declare_resource_as(
                        description,
                        audience,
                        &[],
                        local::Wording::Deployment,
                    )?;
                }
                continue;
            };
            let at = exchange.kind.as_str();
            let client = exchange.client_id.as_str();
            if description
                .exchange_issuers
                .iter()
                .any(|prior| prior.issuer == exchange.provider_id)
            {
                return Err(invalid(
                    "identity.session.duplicate-provider",
                    "the provider already has an exchange connection",
                    at,
                ));
            }
            for audience in &exchange.audiences {
                local::declare_resource_as(description, audience, &[], local::Wording::Deployment)?;
            }
            let role_permissions = if enforces_exchange_grants {
                let perms = permissions(description, facts, &granted);
                check_permission_bound(findings, &pointer, &perms);
                perms
            } else {
                Vec::new()
            };
            let path = functions::jwks_file(client);
            let jwks = inputs.public_jwks.get(&path);
            if let Some((code, message, _)) = key_file_refusal(jwks.map(Vec::as_slice)) {
                return Err(invalid(code, message, at));
            }

            if findings.found.len() != findings_before {
                continue;
            }

            // Keep the office's role binding in the receipt, even when
            // Session has no product token to request. In that case do
            // not register an exchange client or its provider at ThunderID.
            if !exchange.audiences.is_empty() {
                description.exchange_issuers.push(ExchangeIssuer {
                    id: local::derived_uuid(&format!(
                        "{seed}:connection:session:{}",
                        exchange.provider_id
                    )),
                    name: format!("Session identity provider {at}"),
                    issuer: exchange.provider_id.clone(),
                    jwks_endpoint: exchange.provider_jwks.clone(),
                    mapping: ExchangeMapping::IdentityToken {
                        trusted_audience: exchange.trusted_audience.clone(),
                    },
                    clients: if enforces_exchange_grants {
                        vec![client.to_owned()]
                    } else {
                        Vec::new()
                    },
                    token_attributes: BTreeMap::new(),
                });
                let agent_id = local::derived_uuid(&format!("{seed}:machine:{client}"));
                description.machine_clients.push(MachineClient {
                    agent_id: agent_id.clone(),
                    name: format!("Session exchange {client}"),
                    description: "Session product token exchange".to_owned(),
                    client_id: client.to_owned(),
                    public_jwks: String::from_utf8_lossy(jwks.expect("validated JWKS"))
                        .into_owned(),
                    attributes: BTreeMap::new(),
                    token_attributes: Vec::new(),
                    unit: None,
                    access_token_lifetime_seconds: exchange.lifetime_seconds,
                    token_exchange: None,
                    identity_exchange_only: true,
                });
                if enforces_exchange_grants && !role_permissions.is_empty() {
                    description.roles.push(Role {
                        id: local::derived_uuid(&format!("{seed}:role:session-exchange:{client}")),
                        name: format!("Session exchange {client}"),
                        description: "Explicit Session exchange client permissions".to_owned(),
                        permissions: role_permissions,
                        assigned_agents: vec![agent_id.clone()],
                        assigned_users: vec![],
                        assigned_applications: vec![],
                    });
                }
                identities.insert(
                    client.to_owned(),
                    json!({
                        "kind": "machine",
                        "sub": agent_id,
                        "exchange": true,
                        "side": "registry",
                        "publicJwksFile": path,
                        "signingKeyRef": exchange.signing_key_ref,
                    }),
                );
            }

            // Receipt entry reusing ServiceProductBinding, and plain-word report line.
            let mut products_receipt = BTreeMap::new();
            let mut scoped_products = Vec::new();
            let mut unscoped_products = Vec::new();
            for reference in &entry.products {
                let product_facts = &facts.products[reference];
                let mut access_profiles = Vec::new();
                let mut scopes = BTreeSet::new();
                for (_, profile) in granted.iter().filter(|(product, profile)| {
                    *product == reference && profile.exchange.is_none()
                }) {
                    access_profiles
                        .push(LocalId::new(profile.id.as_str()).expect("validated profile id"));
                    scopes.extend(profile.scopes.iter().cloned());
                }
                if scopes.is_empty() && access_profiles.is_empty() {
                    unscoped_products.push(reference.as_str());
                } else {
                    scoped_products.push(reference.as_str());
                }
                products_receipt.insert(
                    LocalId::new(reference.as_str()).expect("validated product reference"),
                    ServiceProductBinding {
                        kind: LocalId::new(product_facts.product.as_str())
                            .expect("validated product name"),
                        project: None,
                        access_profiles: UniqueList::new(access_profiles)
                            .expect("distinct access profiles"),
                        audience: product_facts.audience.clone(),
                        scopes: UniqueList::new(scopes.into_iter().collect())
                            .expect("distinct product scopes"),
                    },
                );
            }
            let mut fetch_order: Vec<String> = exchange.audiences.iter().cloned().collect();
            if let Some(position) = deployment
                .person_audience
                .as_ref()
                .and_then(|person| fetch_order.iter().position(|audience| audience == person))
            {
                let person = fetch_order.remove(position);
                fetch_order.insert(0, person);
            }
            let scopes_receipt: BTreeMap<ExternalId, UniqueList<String>> =
                granted_scopes_by_audience
                    .into_iter()
                    .map(|(audience, scopes)| {
                        (
                            ExternalId::new(audience).expect("validated audience URI"),
                            UniqueList::new(scopes.into_iter().collect())
                                .expect("distinct audience scopes"),
                        )
                    })
                    .collect();
            receipts.insert(
                exchange.client_id.clone(),
                ExchangeReceipt {
                    roles: UniqueList::new(
                        entry
                            .roles
                            .iter()
                            .map(|role| LocalId::new(role.as_str()).expect("validated role id"))
                            .collect(),
                    )
                    .expect("distinct roles"),
                    products: products_receipt,
                    audiences: UniqueList::new(fetch_order).expect("distinct audiences"),
                    scopes: scopes_receipt,
                },
            );
            report_lines.push(format_exchange_report_line(
                at,
                &entry.roles,
                &scoped_products,
                &unscoped_products,
            ));
        }

        Ok((receipts, report_lines))
    }
}

fn join_english_list<S: AsRef<str>>(items: &[S]) -> String {
    match items {
        [] => String::new(),
        [only] => only.as_ref().to_owned(),
        [head @ .., last] => {
            let prefix = head
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(", ");
            format!("{prefix} and {}", last.as_ref())
        }
    }
}

fn format_exchange_report_line(
    kind: &str,
    roles: &[String],
    scoped_products: &[&str],
    unscoped_products: &[&str],
) -> String {
    let wrapped_roles: Vec<String> = roles.iter().map(|role| format!("`{role}`")).collect();
    let roles_text = join_english_list(&wrapped_roles);
    match (scoped_products.is_empty(), unscoped_products.is_empty()) {
        (false, false) => format!(
            "People who sign in through `{kind}` at its identity provider receive {roles_text} on {}, and reach {} without scopes.",
            join_english_list(scoped_products),
            join_english_list(unscoped_products),
        ),
        (false, true) => format!(
            "People who sign in through `{kind}` at its identity provider receive {roles_text} on {}.",
            join_english_list(scoped_products),
        ),
        (true, false) if !roles.is_empty() => format!(
            "People who sign in through `{kind}` at its identity provider receive {roles_text} for pages and reach {} without scopes.",
            join_english_list(unscoped_products),
        ),
        (true, _) => format!(
            "People who sign in through `{kind}` at its identity provider reach {} without scopes.",
            join_english_list(unscoped_products),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{format_exchange_report_line, project, Projection, Severity, Source, ToolingError};

    const FUNCTION_RUNTIME: &str =
        include_str!("../../../registry-session/tests/gateway/runtime-functions.yaml");

    fn project_runtime(text: &str) -> Result<Projection, ToolingError> {
        project(Some(Source {
            label: "runtime-functions.yaml",
            bytes: text.as_bytes(),
        }))
    }

    #[test]
    fn retired_session_caller_is_refused_before_projecting_identity() {
        let text = FUNCTION_RUNTIME.replace(
            "      callers:\n",
            "      callers:\n        coordinator: [{clientId: retired-client}]\n",
        );
        let refusal = project_runtime(&text)
            .err()
            .expect("a retired caller must not be ignored by the Session projection");
        let report = refusal.report().expect("positioned Session refusal");
        assert!(report
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.removed-key"
                && diagnostic.path == "/functions/entries/renew/callers/coordinator"));
    }

    #[test]
    fn retired_session_product_is_refused_before_projecting_identity() {
        let text = FUNCTION_RUNTIME.replace("    product: documents", "    product: coordinator");
        let refusal = project_runtime(&text)
            .err()
            .expect("an unreached module still names a retired product");
        let report = refusal.report().expect("positioned Session refusal");
        assert!(report
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "config.invalid-value"
                && diagnostic.path == "/modules/1/product"));
    }

    #[test]
    fn retired_session_product_name_is_still_a_valid_module_id() {
        let text = FUNCTION_RUNTIME.replace("  - id: data\n", "  - id: coordinator\n");
        assert!(text.contains("  - id: coordinator\n"));
        project_runtime(&text)
            .map_err(|error| error.to_string())
            .unwrap();
    }

    /// A runtime Session itself reads and ships, with a function that reaches
    /// two products as its caller. A fixture of this crate cannot stand in for
    /// it: one that shared the projection's mistake would pass.
    #[test]
    fn a_shipped_session_runtime_with_functions_is_read_by_function_id() {
        let text = FUNCTION_RUNTIME;
        let projection = project_runtime(text)
            .map_err(|error| error.to_string())
            .unwrap();
        let document = projection.session_document.as_ref().unwrap();
        let line_of = |needle: &str| {
            text.lines()
                .position(|line| line.contains(needle))
                .map(|index| index + 1)
        };
        let reached: Vec<_> = projection
            .destinations
            .iter()
            .map(|destination| {
                let placed = document.diagnostic_at_value(
                    Severity::Error,
                    "test",
                    &destination.pointer,
                    "",
                    "",
                );
                (
                    destination.pointer.as_str(),
                    destination.product.as_str(),
                    destination.audience.as_str(),
                    placed.source.and_then(|source| source.line),
                )
            })
            .collect();
        assert_eq!(
            reached,
            [
                (
                    "/functions/entries/renew/asCaller/0",
                    "breg",
                    "https://api.example/person",
                    line_of("module: registry}"),
                ),
                (
                    "/functions/entries/renew/asCaller/1",
                    "casework",
                    "https://casework.example/api",
                    line_of("module: casework}"),
                ),
            ]
        );
    }

    #[test]
    fn format_exchange_report_line_uses_grammatical_product_and_role_lists() {
        assert_eq!(
            format_exchange_report_line(
                "citizen",
                &["resident-applicant".to_owned()],
                &["casework", "documents"],
                &["breg"],
            ),
            "People who sign in through `citizen` at its identity provider receive `resident-applicant` on casework and documents, and reach breg without scopes."
        );
        assert_eq!(
            format_exchange_report_line(
                "citizen",
                &["applicant".to_owned(), "reader".to_owned()],
                &["breg", "casework", "documents"],
                &[],
            ),
            "People who sign in through `citizen` at its identity provider receive `applicant` and `reader` on breg, casework and documents."
        );
        assert_eq!(
            format_exchange_report_line("citizen", &[], &[], &["breg"]),
            "People who sign in through `citizen` at its identity provider reach breg without scopes."
        );
    }
}
