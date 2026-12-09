// SPDX-License-Identifier: Apache-2.0
//! The issuer-facing subset of the Session runtime file. Session owns the
//! runtime schema and checks the configuration before opening a listener.

use super::*;
use registry_platform_config::{
    session_scopes::ProductTokenScopes, SecretProvider, SecretReference,
};
use registry_platform_yaml::{
    ApiVersion, EnvelopeRule, Expect, ExternalId, FormatSpec, LocalId, Reader, UniqueList,
};
use serde::Deserialize;

const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "PlatformSessionRuntimeConfig",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(
            "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
        )],
        retired_api_versions: &[],
    },
    removed_keys: &[],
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
    audiences: BTreeSet<String>,
    scopes: ProductTokenScopes,
    lifetime_seconds: u32,
}

#[derive(Default)]
pub(super) struct Projection {
    pub(super) exchanges: Vec<Exchange>,
    pub(super) issuer: Option<String>,
}

fn invalid(code: &'static str, message: &'static str, kind: &str) -> ToolingError {
    ToolingError::IdentityRefused {
        code,
        message,
        location: format!("Session runtime /signIns/{kind}"),
    }
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, ToolingError> {
    use std::os::unix::fs::OpenOptionsExt as _;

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
            return Ok(bytes);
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
            (None, None) => continue,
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
            if module
                .sign_ins
                .as_ref()
                .is_some_and(|kinds| !kinds.iter().any(|allowed| allowed == kind))
            {
                continue;
            }
            for audience in std::iter::once(&module.audience).chain(
                module
                    .source_reads
                    .iter()
                    .map(|reads| &reads.source_audience),
            ) {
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
        if audiences.is_empty() || audiences.len() > 4 {
            return Err(invalid(
                "identity.session.audience-count",
                "an external sign-in kind must reach one to four distinct module audiences",
                at,
            ));
        }
        let admitted: Vec<_> = audiences.iter().map(String::as_str).collect();
        if !tokens.scopes.audience_mismatches(&admitted).is_empty() {
            return Err(invalid(
                "identity.session.exchange-scope-audiences",
                "productTokens.scopes must list every reachable audience and only those audiences",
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
            audiences,
            scopes: tokens.scopes.clone(),
            lifetime_seconds: lifetime_seconds.min(3600),
        });
    }
    result.issuer = Some(runtime.issuer.id);
    Ok(result)
}

impl Projection {
    fn check_grants(&self, deployment: &IdentityDeployment) -> Result<(), ToolingError> {
        let mut grants: BTreeMap<_, _> = deployment
            .external_exchange_grants
            .iter()
            .enumerate()
            .map(|(index, grant)| (grant.target(), (index, grant)))
            .collect();
        for exchange in &self.exchanges {
            for audience in &exchange.audiences {
                let scopes = exchange
                    .scopes
                    .for_audience(audience)
                    .expect("projection checks scope map coverage");
                if scopes.is_empty() {
                    continue;
                }
                let target = (
                    exchange.client_id.as_str(),
                    exchange.provider_id.as_str(),
                    audience.as_str(),
                );
                let matched = grants.remove(&target).is_some_and(|(_, grant)| {
                    grant.scopes.len() == scopes.len()
                        && scopes.iter().all(|scope| {
                            grant
                                .scopes
                                .iter()
                                .any(|approved| approved == scope.as_str())
                        })
                });
                if !matched {
                    return Err(invalid(
                        "identity.session.exchange-grant-mismatch",
                        "match the requested scopes to a reviewed externalExchangeGrants entry for the exchange client, external issuer and audience",
                        &format!("{}/productTokens/scopes", exchange.kind),
                    ));
                }
            }
        }
        if let Some((index, _)) = grants.values().min_by_key(|(index, _)| *index) {
            return Err(ToolingError::IdentityRefused {
                code: "identity.session.unused-exchange-grant",
                message: "remove the external exchange grant without a matching Session request",
                location: format!("identity deployment /externalExchangeGrants/{index}"),
            });
        }
        if let Some(exchange) = self
            .exchanges
            .iter()
            .find(|exchange| exchange.scopes.requests_scopes())
        {
            return Err(invalid(
                "identity.session.exchange-scopes",
                "set productTokens.scopes to empty for unscoped generation, or use issuer generation with explicit grant enforcement",
                &format!("{}/productTokens/scopes", exchange.kind),
            ));
        }
        Ok(())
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
        self.check_grants(deployment)?;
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

    pub(super) fn render(
        &self,
        description: &mut crate::description::IssuerDescription,
        inputs: &Inputs<'_>,
        issuer: &str,
        identities: &mut BTreeMap<String, Value>,
    ) -> Result<(), ToolingError> {
        if self
            .issuer
            .as_deref()
            .is_some_and(|session| session != issuer)
        {
            return Err(ToolingError::IdentityRefused {
                code: "identity.session.issuer-mismatch",
                message: "the Session product token issuer must equal the products' issuer",
                location: "Session runtime /issuer/id".to_owned(),
            });
        }
        let seed = description.session.id.clone();
        for exchange in &self.exchanges {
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
                clients: Vec::new(),
                token_attributes: BTreeMap::new(),
            });
            let path = functions::jwks_file(client);
            let jwks = inputs.public_jwks.get(&path);
            if let Some((code, message, _)) = key_file_refusal(jwks.map(Vec::as_slice)) {
                return Err(invalid(code, message, at));
            }
            let agent_id = local::derived_uuid(&format!("{seed}:machine:{client}"));
            description.machine_clients.push(MachineClient {
                agent_id: agent_id.clone(),
                name: format!("Session exchange {client}"),
                description: "Session product token exchange".to_owned(),
                client_id: client.to_owned(),
                public_jwks: String::from_utf8_lossy(jwks.expect("validated JWKS")).into_owned(),
                attributes: BTreeMap::new(),
                token_attributes: Vec::new(),
                unit: None,
                access_token_lifetime_seconds: exchange.lifetime_seconds,
                token_exchange: None,
                identity_exchange_only: true,
            });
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
        Ok(())
    }
}
