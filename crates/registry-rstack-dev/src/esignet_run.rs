// SPDX-License-Identifier: Apache-2.0

//! Projection of an authored Registry Session file into one private run copy.
//!
//! The caller supplies the existing development-loopback runtime skeleton and
//! every generated secret reference. This module retains the authored route,
//! sign-in and person-facing settings, and changes no authored file.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
};

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use registry_platform_config::session_functions::{SessionFunctionsBlock, SESSION_RUNTIME_FORMAT};
use registry_platform_config::session_scopes::ProductTokenScopes;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, PublicJwk};
use registry_platform_yaml::{Expect, LocalId, Reader, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;
use zeroize::Zeroizing;

use super::{
    bindings::encode_private_jwk,
    browser::{EsignetClient, EsignetExchangeClient},
    issuer::EsignetIssuer,
    plan, read_private,
    shared_sign_in::{Binding, Lease, Offer, Selection},
    write_private,
};

const API_VERSION: &str = "id.registrystack.org/formats/platform/session-runtime/v1alpha1";
const KIND: &str = "PlatformSessionRuntimeConfig";
const RETAINED_SETTINGS: &[&str] = &[
    "logLevel",
    "personAudience",
    "personRoles",
    "modules",
    "pages",
    "functions",
    "signIns",
    "session",
    "me",
    "rateLimits",
];

/// The run-local stand-in for one authored external provider.
#[derive(Clone)]
pub(super) struct ProviderBinding {
    pub(super) issuer: String,
}

/// Public, non-secret facts printed when one authored kind uses the stand-in.
#[derive(Serialize)]
pub(super) struct ExternalKindFact {
    pub(super) kind: String,
    pub(super) replaced_provider_id: String,
}

/// One loopback provider ready for ProductRunner to start.
pub(super) struct PreparedProvider {
    pub(super) kind: String,
    pub(super) listener: TcpListener,
    pub(super) issuer: Arc<EsignetIssuer>,
    pub(super) client: EsignetClient,
    pub(super) offer: Option<Offer>,
}

/// One native browser client and the authored sign-in kinds sharing it.
pub(super) struct PreparedNativeClient {
    pub(super) kinds: BTreeSet<String>,
    pub(super) client: super::browser::BrowserClient,
}

/// Generated run bindings for all sign-in kinds in one checked Session file.
pub(super) struct PreparedExternalSignIns {
    pub(super) secret_references: BTreeMap<String, String>,
    pub(super) provider_bindings: BTreeMap<String, ProviderBinding>,
    pub(super) providers: Vec<PreparedProvider>,
    pub(super) lease: Option<Lease>,
    pub(super) shared_identity: Option<String>,
    pub(super) exchanges: Vec<EsignetExchangeClient>,
    pub(super) native_clients: Vec<PreparedNativeClient>,
    pub(super) facts: Vec<ExternalKindFact>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MaterialKind {
    Secret,
    PrivateJwk,
}

/// Generate the private run bindings for an already checked authored Session
/// file without resolving or opening any authored secret reference.
///
/// `browser_people` maps each declared browser-eligible alias to its checked
/// person subject. `products_by_kind` maps each external sign-in kind to the
/// exact compiled product keys and audiences Session exchanges for that kind.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_external_sign_ins(
    selection: Option<&Selection>,
    authored: &Path,
    expected_digest: &str,
    run_root: &Path,
    retained_key_root: Option<&Path>,
    callback_origin: &str,
    browser_people: &BTreeMap<String, String>,
    products_by_kind: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<PreparedExternalSignIns> {
    let callback_origin = stand_in_origin(callback_origin)
        .context("the application callback origin is not exact loopback")?;
    ensure!(
        !browser_people.is_empty()
            && browser_people
                .iter()
                .all(|(alias, subject)| !alias.is_empty() && !subject.is_empty()),
        "external sign-in requires checked browser-eligible people"
    );
    private_directory(run_root)?;
    if let Some(root) = retained_key_root {
        private_directory(root)?;
    }

    let source = read_authored_document(authored, Some(expected_digest))?;
    let authored_document = source.to_json_value();
    let authored_object = authored_document
        .as_object()
        .context("the Session file must be a mapping")?;
    check_identity_provider_ids(authored_object)?;
    let sign_ins = authored_object
        .get("signIns")
        .and_then(Value::as_object)
        .context("the authored Session file must declare signIns as a mapping")?;

    let mut material_kinds = BTreeMap::new();
    for setting in RETAINED_SETTINGS {
        if let Some(value) = retained_setting(authored_object, setting) {
            collect_secret_references(&value, &mut material_kinds, false)?;
        }
    }
    let mut secret_references = BTreeMap::new();
    let mut public_keys = BTreeMap::new();
    let mut material_values = BTreeMap::new();
    for (index, (authored_reference, material_kind)) in material_kinds.iter().enumerate() {
        let name = format!("session-secret-{index}");
        let bytes = fresh_material(*material_kind)?;
        if *material_kind == MaterialKind::PrivateJwk {
            public_keys.insert(
                authored_reference.clone(),
                public_key(&bytes).with_context(|| {
                    format!("cannot prepare generated signing key for {authored_reference}")
                })?,
            );
        }
        write_private(&run_root.join(&name), &bytes)?;
        secret_references.insert(authored_reference.clone(), format!("secret:file/{name}"));
        material_values.insert(authored_reference.clone(), bytes);
    }

    let external_names = sign_ins
        .iter()
        .filter_map(|(kind, sign_in)| {
            sign_in
                .get("identityProvider")
                .is_some_and(|provider| !provider.is_null())
                .then_some(kind.clone())
        })
        .collect::<BTreeSet<_>>();
    ensure!(
        products_by_kind.keys().cloned().collect::<BTreeSet<_>>() == external_names,
        "the compiled product bindings do not exactly match the authored external sign-in kinds"
    );

    if let Some(selected) = selection {
        ensure!(
            external_names.contains(&selected.kind),
            "RSTACK_DEV_SHARED_SIGN_IN requires an authored eSignet kind."
        );
    }
    let mut lease = None;
    let mut provider_bindings = BTreeMap::new();
    let mut providers = Vec::new();
    let mut exchanges = Vec::new();
    let mut native_clients: BTreeMap<String, (String, PreparedNativeClient)> = BTreeMap::new();
    let mut facts = Vec::new();
    for (kind, sign_in) in sign_ins {
        ensure!(
            LocalId::new(kind.as_str()).is_ok(),
            "sign-in kind is not a checked local identifier"
        );
        let sign_in = sign_in
            .as_object()
            .with_context(|| format!("sign-in kind {kind} must be a mapping"))?;
        let provider = sign_in
            .get("identityProvider")
            .filter(|provider| !provider.is_null());
        let product = sign_in
            .get("productTokens")
            .filter(|product| !product.is_null());
        ensure!(
            provider.is_some() == product.is_some(),
            "external sign-in kind {kind} must declare both identityProvider and productTokens"
        );
        if provider.is_none() {
            ensure!(
                sign_in.get("clientSigningKeyRef").is_none(),
                "native sign-in kind {kind} uses unsupported signing-key authentication"
            );
            let reference = sign_in
                .get("clientSecretRef")
                .and_then(Value::as_str)
                .with_context(|| format!("native sign-in kind {kind} has no clientSecretRef"))?;
            let secret = material_values
                .get(reference)
                .with_context(|| format!("native sign-in kind {kind} has no generated secret"))?;
            let secret = std::str::from_utf8(secret)
                .with_context(|| format!("native sign-in kind {kind} has an invalid secret"))?;
            let client_id = required_text(sign_in, "clientId", kind)?;
            if let Some((registered_reference, registered)) = native_clients.get_mut(&client_id) {
                ensure!(
                    registered_reference.as_str() == reference,
                    "native sign-in kinds sharing a clientId must use the same clientSecretRef"
                );
                registered.kinds.insert(kind.clone());
            } else {
                native_clients.insert(
                    client_id.clone(),
                    (
                        reference.to_owned(),
                        PreparedNativeClient {
                            kinds: BTreeSet::from([kind.clone()]),
                            client: super::browser::BrowserClient::for_callback(
                                client_id,
                                Zeroizing::new(secret.to_owned()),
                                &callback_origin,
                                "/session/callback",
                            ),
                        },
                    ),
                );
            }
            continue;
        }
        let provider = provider
            .and_then(Value::as_object)
            .with_context(|| format!("identityProvider for kind {kind} must be a mapping"))?;
        let replaced_provider_id = provider
            .get("id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .with_context(|| format!("identityProvider for kind {kind} has no id"))?
            .to_owned();
        for endpoint in ["authorization", "token", "jwks"] {
            required_text(provider, endpoint, kind)?;
        }
        let provider_client_id = required_text(sign_in, "clientId", kind)?;
        let product = product
            .and_then(Value::as_object)
            .with_context(|| format!("productTokens for kind {kind} must be a mapping"))?;
        let product_client_id = required_text(product, "clientId", kind)?;
        ensure!(
            provider_client_id != product_client_id,
            "external sign-in kind {kind} must use distinct provider and product clients"
        );
        let product_key_reference = product
            .get("signingKeyRef")
            .and_then(Value::as_str)
            .with_context(|| format!("productTokens for kind {kind} has no signingKeyRef"))?;
        let product_public_key = public_keys
            .get(product_key_reference)
            .with_context(|| format!("productTokens for kind {kind} has no generated key"))?
            .clone();

        let provider_public_key =
            if let Some(reference) = sign_in.get("clientSigningKeyRef").and_then(Value::as_str) {
                public_keys
                    .get(reference)
                    .with_context(|| format!("sign-in kind {kind} has no generated client key"))?
                    .clone()
            } else {
                ensure!(
                    sign_in
                        .get("clientSecretRef")
                        .and_then(Value::as_str)
                        .is_some(),
                    "sign-in kind {kind} requires exactly one client credential"
                );
                // The runtime keeps clientSecretRef so the private_key_jwt-only
                // stand-in refuses it. This unrelated public key gives the
                // provider an exact registration without manufacturing a secret
                // authentication path.
                let bytes = fresh_material(MaterialKind::PrivateJwk)?;
                public_key(&bytes)?
            };

        let client = EsignetClient {
            id: provider_client_id.clone(),
            public_key: provider_public_key,
            redirect_uri: format!("{callback_origin}/session/callback"),
        };
        let sharing = selection.filter(|choice| choice.kind == *kind);
        ensure!(
            sharing.is_none() || sign_in.contains_key("clientSigningKeyRef"),
            "Shared preview sign-in requires clientSigningKeyRef on the selected kind."
        );
        let Binding {
            issuer: stand_in_issuer,
            key: provider_key,
            subjects,
        } = if let Some(owner) = sharing.and_then(|choice| choice.owner.as_deref()) {
            let (connection, binding) = Lease::join(
                run_root,
                owner,
                replaced_provider_id.clone(),
                client,
                browser_people,
            )?;
            lease = Some(connection);
            binding
        } else {
            // Sharing has a separate retained identity namespace. Never reuse
            // a standalone subject key or correlate different authored providers.
            let name = if sharing.is_some() {
                let digest = registry_platform_config::sha256_uri(replaced_provider_id.as_bytes());
                format!("esignet-shared-{kind}-{}", &digest[7..])
            } else {
                format!("esignet-subject-{kind}")
            };
            let port_path = retained_key_root
                .filter(|_| sharing.is_some())
                .map(|root| root.join(format!("{name}.port")));
            let listener = shared_listener(port_path.as_deref())?;
            let subject_key = retained_material(retained_key_root, &name, || {
                let mut bytes = Zeroizing::new(vec![0; 32]);
                getrandom::fill(&mut bytes).context("cannot create eSignet subject key")?;
                Ok(bytes)
            })?;
            let issuer = Arc::new(EsignetIssuer::create(&subject_key)?);
            let binding = Binding {
                issuer: format!("http://{}", listener.local_addr()?),
                key: issuer.public_key(),
                subjects: issuer.checked_subject_bindings(&provider_client_id, browser_people)?,
            };
            let offer = sharing
                .map(|_| Offer::bind(run_root, replaced_provider_id.clone()))
                .transpose()?;
            providers.push(PreparedProvider {
                kind: kind.clone(),
                listener,
                issuer,
                client,
                offer,
            });
            binding
        };
        let products = &products_by_kind[kind];
        ensure!(
            !products.is_empty()
                && products
                    .iter()
                    .all(|(product_key, audience)| !product_key.is_empty() && !audience.is_empty()),
            "external sign-in kind {kind} has no exact compiled product binding"
        );
        let product_scopes = scopes_by_product(&source, kind, products)?;
        exchanges.push(EsignetExchangeClient {
            kind: kind.clone(),
            provider_issuer: stand_in_issuer.clone(),
            provider_client_id,
            provider_key,
            client_id: product_client_id,
            public_key: product_public_key,
            product_scopes,
            subjects,
        });
        provider_bindings.insert(
            kind.clone(),
            ProviderBinding {
                issuer: stand_in_issuer,
            },
        );
        facts.push(ExternalKindFact {
            kind: kind.clone(),
            replaced_provider_id,
        });
    }
    providers.sort_by(|left, right| left.kind.cmp(&right.kind));
    exchanges.sort_by(|left, right| left.kind.cmp(&right.kind));
    let native_clients = native_clients
        .into_values()
        .map(|(_, client)| client)
        .collect();
    facts.sort_by(|left, right| left.kind.cmp(&right.kind));
    // A startup journey can seed records for any external kind. Keep every
    // authored provider, client and pairwise subject-to-person binding in
    // deterministic kind order. Only the shared issuer has a stable port.
    let shared_identity = if let Some(selected) = selection {
        let bindings = exchanges
            .iter()
            .map(|exchange| {
                (
                    &exchange.kind,
                    &exchange.provider_client_id,
                    &exchange.client_id,
                    &exchange.subjects,
                )
            })
            .collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&(
            selected.owner.is_some(),
            &selected.kind,
            &provider_bindings[&selected.kind].issuer,
            &facts,
            bindings,
        ))?;
        Some(registry_platform_config::sha256_uri(&bytes))
    } else {
        None
    };
    Ok(PreparedExternalSignIns {
        lease,
        shared_identity,
        secret_references,
        provider_bindings,
        providers,
        exchanges,
        native_clients,
        facts,
    })
}

pub(super) fn read_authored(path: &Path, expected_digest: Option<&str>) -> Result<Value> {
    Ok(read_authored_document(path, expected_digest)?.to_json_value())
}

pub(super) fn read_authored_document(
    path: &Path,
    expected_digest: Option<&str>,
) -> Result<registry_platform_yaml::Document> {
    let bytes = plan::read(path, registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64)
        .with_context(|| format!("cannot read Session file {}", path.display()))?;
    if let Some(expected_digest) = expected_digest {
        ensure!(
            registry_platform_config::sha256_uri(&bytes) == expected_digest,
            "the checked authored Session file changed after application preparation"
        );
    }
    Ok(Reader::new(path.display().to_string())
        .read(&bytes, &Expect::one(&SESSION_RUNTIME_FORMAT))?)
}

fn reused_identity_provider(authored: &Map<String, Value>) -> Result<Option<String>> {
    let mut providers = BTreeSet::new();
    if let Some(issuer) = authored
        .get("issuer")
        .and_then(|issuer| issuer.get("id"))
        .and_then(Value::as_str)
    {
        providers.insert(issuer);
    }
    let sign_ins = authored
        .get("signIns")
        .and_then(Value::as_object)
        .context("the authored Session file must declare signIns as a mapping")?;
    for (kind, sign_in) in sign_ins {
        let Some(provider) = sign_in
            .get("identityProvider")
            .filter(|provider| !provider.is_null())
        else {
            continue;
        };
        let id = provider
            .get("id")
            .and_then(Value::as_str)
            .with_context(|| format!("identityProvider for kind {kind} has no id"))?;
        if !providers.insert(id) {
            return Ok(Some(kind.clone()));
        }
    }
    Ok(None)
}

fn check_identity_provider_ids(authored: &Map<String, Value>) -> Result<()> {
    if let Some(kind) = reused_identity_provider(authored)? {
        anyhow::bail!(
            "platform.session-runtime.reused-identity-provider at /signIns/{kind}/identityProvider/id: the identity provider must differ from the product issuer and every other kind's provider"
        );
    }
    Ok(())
}

pub(super) fn external_sign_in_kinds(
    authored: &super::preview::AuthoredSession,
) -> Result<BTreeSet<String>> {
    let decoded = read_authored_document(&authored.file, Some(&authored.digest))?;
    let value = decoded.to_json_value();
    let document = value
        .as_object()
        .context("the Session file must be a mapping")?;
    if let Some(kind) = reused_identity_provider(document)? {
        let pointer = format!(
            "/signIns/{}/identityProvider/id",
            registry_platform_yaml::escape_pointer_segment(&kind)
        );
        let diagnostic = decoded.diagnostic_at_value(
            Severity::Error,
            "platform.session-runtime.reused-identity-provider",
            &pointer,
            "The identity provider must differ from the product issuer and every other kind's provider.",
            "Configure a distinct provider issuer identifier.",
        );
        return Err(decoded.report_with([diagnostic]).into());
    }
    Ok(document
        .get("signIns")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, sign_in)| {
            sign_in
                .get("identityProvider")
                .is_some_and(|provider| !provider.is_null())
        })
        .map(|(kind, _)| kind.clone())
        .collect())
}

fn read_product_scopes(product: &Map<String, Value>, kind: &str) -> Result<ProductTokenScopes> {
    let path = format!(
        "/signIns/{}/productTokens/scopes",
        registry_platform_yaml::escape_pointer_segment(kind)
    );
    let scopes = product
        .get("scopes")
        .with_context(|| format!("{path} is required"))?;
    ProductTokenScopes::deserialize(scopes).map_err(|_| {
        anyhow::anyhow!("{path} must be a scope list or an audience map of scope lists")
    })
}

pub(super) fn scopes_by_product(
    source: &registry_platform_yaml::Document,
    kind: &str,
    products: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let path = format!(
        "/signIns/{}/productTokens/scopes",
        registry_platform_yaml::escape_pointer_segment(kind)
    );
    let scopes: ProductTokenScopes = source.decode_at(&path)?;
    let audiences = products.values().map(String::as_str).collect::<Vec<_>>();
    let findings = scopes
        .audience_mismatches(&audiences)
        .into_iter()
        .map(|mismatch| {
            let (code, message, action) = mismatch.diagnostic_details();
            source.diagnostic_at_value(Severity::Error, code, &path, &message, action)
        })
        .collect::<Vec<_>>();
    if !findings.is_empty() {
        return Err(source.report_with(findings).into());
    }

    products
        .iter()
        .map(|(key, audience)| {
            let list = scopes
                .for_audience(audience)
                .context("missing checked product scope list")?;
            Ok((
                key.clone(),
                list.iter().map(|scope| scope.as_str().to_owned()).collect(),
            ))
        })
        .collect()
}

fn required_text(object: &Map<String, Value>, name: &str, kind: &str) -> Result<String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .with_context(|| format!("sign-in kind {kind} has no {name}"))
}

/// One authored setting the run keeps. The authored `session.store` names the
/// deployment's own database and sealing keys, so the run's store takes its
/// place and none of its references reaches the run.
fn retained_setting(authored: &Map<String, Value>, setting: &str) -> Option<Value> {
    let mut value = authored.get(setting)?.clone();
    if setting == "session" {
        if let Some(session) = value.as_object_mut() {
            session.remove("store");
        }
    }
    Some(value)
}

fn collect_secret_references(
    value: &Value,
    references: &mut BTreeMap<String, MaterialKind>,
    inside_product_tokens: bool,
) -> Result<()> {
    match value {
        Value::Object(object) => {
            for (name, value) in object {
                // Audience keys are data, including URIs that end in Ref.
                if inside_product_tokens && name == "scopes" {
                    continue;
                }
                if name.ends_with("Ref") {
                    let reference = value
                        .as_str()
                        .with_context(|| format!("{name} must be a secret reference"))?;
                    let kind = if matches!(name.as_str(), "signingKeyRef" | "clientSigningKeyRef") {
                        MaterialKind::PrivateJwk
                    } else {
                        MaterialKind::Secret
                    };
                    if let Some(previous) = references.insert(reference.to_owned(), kind) {
                        ensure!(
                            previous == kind,
                            "one authored secret reference cannot be both a key and a value"
                        );
                    }
                } else {
                    collect_secret_references(value, references, name == "productTokens")?;
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_secret_references(value, references, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn fresh_material(kind: MaterialKind) -> Result<Zeroizing<Vec<u8>>> {
    match kind {
        MaterialKind::PrivateJwk => {
            encode_private_jwk(&generate_private_jwk(GeneratedKeyAlgorithm::Es256)?)
        }
        MaterialKind::Secret => {
            let mut random = Zeroizing::new([0_u8; 32]);
            getrandom::fill(random.as_mut()).context("cannot generate a Session run secret")?;
            Ok(Zeroizing::new(
                URL_SAFE_NO_PAD.encode(random.as_slice()).into_bytes(),
            ))
        }
    }
}

fn public_key(bytes: &[u8]) -> Result<PublicJwk> {
    let text = std::str::from_utf8(bytes).context("invalid generated signing key encoding")?;
    let key = registry_platform_crypto::PrivateJwk::parse(text)
        .map_err(|_| anyhow::anyhow!("invalid generated signing key"))?;
    Ok(key.public())
}

fn shared_listener(path: Option<&Path>) -> Result<TcpListener> {
    let Some(path) = path else {
        return Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?);
    };
    let saved = super::retained_loopback_port(path, "shared sign-in provider")?;
    ensure!(
        saved.is_some() || !path.with_extension("").try_exists()?,
        "Missing retained shared sign-in port. Restore the original development state. A clean start discards this project's data."
    );
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, saved.unwrap_or_default())).context(concat!(
            "Cannot bind the retained shared sign-in port. Free the original port and retry. ",
            "A clean start discards this project's data."
        ))?;
    if saved.is_none() {
        write_private(path, listener.local_addr()?.port().to_string().as_bytes())?;
    }
    Ok(listener)
}

fn retained_material(
    retained_root: Option<&Path>,
    name: &str,
    fresh: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let Some(root) = retained_root else {
        return fresh();
    };
    let path = root.join(name);
    let marker = root.join(format!("kept-key-{name}"));
    let recorded = read_private(&marker)?.is_some();
    let bytes = match read_private(&path)? {
        Some(bytes) => Zeroizing::new(bytes),
        None => {
            ensure!(
                !recorded,
                "Retained Session key {} is missing. Start with --clean",
                path.display()
            );
            let bytes = fresh()?;
            write_private(&path, &bytes)?;
            bytes
        }
    };
    if !recorded {
        write_private(&marker, b"")?;
    }
    Ok(bytes)
}

fn private_directory(path: &Path) -> Result<()> {
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_dir()
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && metadata.mode() & 0o077 == 0,
            "{} is not an owner-only directory",
            path.display()
        );
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(path)
        .with_context(|| format!("cannot create private run directory {}", path.display()))
}

/// Check that each authored Session entry uses the preview's caller kind.
pub(super) fn check_preview_function_entries<'a>(
    functions: Option<&Value>,
    page_functions: impl IntoIterator<Item = (&'a str, bool)>,
) -> plan::SemanticResult<()> {
    let expected = page_functions.into_iter().collect::<BTreeMap<_, _>>();
    let entries = functions
        .and_then(|functions| functions.get("entries"))
        .and_then(Value::as_object);
    plan::require(
        !entries
            .into_iter()
            .flatten()
            .any(|(_, entry)| entry.pointer("/callers/coordinator").is_some()),
        "/preview",
        "Coordinator is retired. The Session file declares a Coordinator function caller.",
        "Keep existing cases on their original installation.",
    )?;
    if expected.is_empty() {
        return plan::require(
            entries.is_none_or(Map::is_empty),
            "/preview",
            "The Session file declares function entries, but the service has no preview page functions.",
            "Use a Session file without function entries for this preview, or declare matching page callers in service.yaml.",
        );
    }

    let machine_audience = functions
        .and_then(|functions| functions.get("machineAudience"))
        .is_some_and(|value| !value.is_null());
    let machine_callers = entries.into_iter().flatten().any(|(_, entry)| {
        entry
            .pointer("/callers/machine")
            .and_then(Value::as_array)
            .is_some_and(|callers| !callers.is_empty())
    });
    plan::require(
        !machine_audience && !machine_callers,
        "/preview",
        "The authored Session file includes machine function settings.",
        "Use a Session file with page function callers for this preview. Keep local machine callers in service.yaml.",
    )?;

    let mut details = Vec::new();
    for (public, caller, other) in [(false, "page", "public"), (true, "public", "page")] {
        let missing: Vec<_> = expected
            .iter()
            .filter_map(|(&id, &is_public)| {
                let actual = entries
                    .and_then(|entries| entries.get(id))
                    .map(|entry| &entry["callers"]);
                let matches = actual.is_some_and(|actual| {
                    actual[caller].is_object() && actual.get(other).is_none()
                });
                (public == is_public && !matches).then_some(id)
            })
            .collect();
        if !missing.is_empty() {
            details.push(format!(
                "Missing Session {caller} callers for {}.",
                missing.join(", ")
            ));
        }
    }
    let extra = entries
        .into_iter()
        .flat_map(Map::keys)
        .map(String::as_str)
        .filter(|id| !expected.contains_key(id))
        .collect::<Vec<_>>();
    if details.is_empty() && extra.is_empty() {
        return Ok(());
    }
    if !extra.is_empty() {
        details.push(format!(
            "Only Session declares callers for {}.",
            extra.join(", ")
        ));
    }
    plan::refuse(
        "/preview",
        &format!(
            "Session and service.yaml declare different preview page functions. {}",
            details.join(" ")
        ),
        if expected.values().any(|public| *public) {
            "Declare matching page or public functions in the Session file."
        } else {
            "Declare matching page functions in the Session file, or remove the page callers from service.yaml."
        },
    )
}

/// Keep the authored Casework source route aligned with the checked review relay.
pub(super) fn check_preview_review_source(
    modules: Option<&Value>,
    runs_review_relay: bool,
) -> plan::SemanticResult<()> {
    let has_source_reads = modules
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|module| {
            module
                .get("sourceReads")
                .is_some_and(|reads| !reads.is_null())
        });
    match (runs_review_relay, has_source_reads) {
        (true, false) => plan::refuse(
            "/preview",
            "The preview runs current-source Casework review, but the Session file declares no sourceReads.",
            "Declare sourceReads on the Casework module in the Session file, or remove the current-source review binding from the development project.",
        ),
        (false, true) => plan::refuse(
            "/preview",
            "The Session file declares sourceReads, but the preview has no current-source Casework review binding.",
            "Configure the paired Casework review source for this development project, or use a Session file without sourceReads.",
        ),
        _ => Ok(()),
    }
}

/// Project one checked authored Session file onto an already generated
/// development-loopback runtime skeleton.
///
/// `secret_references` maps each authored `*Ref` value in the retained blocks
/// to an owner-generated run reference. Requiring the complete map prevents a
/// production key path from leaking into the private run copy.
pub(super) fn project(
    authored: &Path,
    expected_digest: Option<&str>,
    deployment_declaration_digest: &str,
    mut development: Value,
    providers: &BTreeMap<String, ProviderBinding>,
    secret_references: &BTreeMap<String, String>,
) -> Result<Value> {
    let authored = read_authored(authored, expected_digest)?;
    let authored = authored
        .as_object()
        .context("the Session file must be a mapping")?;
    let development = development
        .as_object_mut()
        .context("the development Session runtime must be a mapping")?;
    ensure!(
        development.get("apiVersion").and_then(Value::as_str) == Some(API_VERSION)
            && development.get("kind").and_then(Value::as_str) == Some(KIND),
        "the development Session runtime has the wrong apiVersion or kind"
    );
    ensure!(
        development
            .get("issuer")
            .and_then(Value::as_object)
            .is_some()
            && development
                .get("secretProviders")
                .and_then(Value::as_object)
                .is_some(),
        "the development Session runtime lacks its run issuer or secret provider"
    );

    let generated_functions = development.get("functions").cloned();
    let generated_store = development
        .get("session")
        .and_then(|session| session.get("store"))
        .cloned();
    check_preview_review_source(
        authored.get("modules"),
        development.contains_key("reviewCheckListener"),
    )?;
    let mut used_references = BTreeSet::new();
    for setting in RETAINED_SETTINGS {
        match retained_setting(authored, setting) {
            Some(mut value) => {
                replace_secret_references(
                    &mut value,
                    secret_references,
                    &mut used_references,
                    false,
                )?;
                if matches!(*setting, "modules" | "pages") && !development.contains_key("gateway") {
                    for route in value.as_array_mut().into_iter().flatten() {
                        if let Some(route) = route.as_object_mut() {
                            // The preview gateway binds these route prefixes to its local services.
                            route.remove("upstream");
                        }
                    }
                }
                development.insert((*setting).to_owned(), value);
            }
            None => {
                development.remove(*setting);
            }
        }
    }
    if let Some(store) = generated_store {
        development
            .entry("session")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .context("the Session file must declare session as a mapping")?
            .insert("store".to_owned(), store);
    }
    ensure!(
        used_references.len() == secret_references.len()
            && secret_references
                .keys()
                .all(|reference| used_references.contains(reference)),
        "a generated Session secret reference does not replace an authored reference"
    );
    if let Some(generated) = generated_functions {
        let page_functions = generated["entries"]
            .as_object()
            .into_iter()
            .flat_map(|entries| entries.iter())
            .map(|(id, entry)| (id.as_str(), entry.pointer("/callers/public").is_some()));
        check_preview_function_entries(development.get("functions"), page_functions)?;
        let functions = development
            .get_mut("functions")
            .context("missing checked Session preview functions")?;
        bind_preview_service_keys(functions, generated, deployment_declaration_digest)?;
    }

    let sign_ins = development
        .get_mut("signIns")
        .and_then(Value::as_object_mut)
        .context("the authored Session file must declare signIns as a mapping")?;
    let external_names = sign_ins
        .iter()
        .filter_map(|(kind, sign_in)| {
            sign_in
                .get("identityProvider")
                .is_some_and(|provider| !provider.is_null())
                .then_some(kind.clone())
        })
        .collect::<BTreeSet<_>>();
    ensure!(
        providers.keys().cloned().collect::<BTreeSet<_>>() == external_names,
        "the eSignet provider bindings do not exactly match the authored external sign-in kinds"
    );

    for (kind, sign_in) in sign_ins {
        let sign_in = sign_in
            .as_object_mut()
            .with_context(|| format!("sign-in kind {kind} must be a mapping"))?;
        let provider_declared = sign_in
            .get("identityProvider")
            .is_some_and(|provider| !provider.is_null());
        let product_declared = sign_in
            .get("productTokens")
            .is_some_and(|product| !product.is_null());
        ensure!(
            provider_declared == product_declared,
            "external sign-in kind {kind} must declare both identityProvider and productTokens"
        );
        let credential_count = usize::from(sign_in.get("clientSecretRef").is_some())
            + usize::from(sign_in.get("clientSigningKeyRef").is_some());
        ensure!(
            credential_count == 1,
            "sign-in kind {kind} must retain exactly one client credential"
        );
        let client_id = sign_in
            .get("clientId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("sign-in kind {kind} has no clientId"))?;
        ensure!(
            sign_in.get("scopes").and_then(Value::as_array).is_some(),
            "sign-in kind {kind} has no scopes list"
        );
        if !provider_declared {
            continue;
        }
        let binding = &providers[kind];
        let origin = stand_in_origin(&binding.issuer)
            .with_context(|| format!("invalid eSignet stand-in for kind {kind}"))?;
        sign_in.insert(
            "identityProvider".to_owned(),
            json!({
                "id": origin,
                "authorization": format!("{origin}/authorize"),
                "token": format!("{origin}/token"),
                "jwks": format!("{origin}/jwks"),
            }),
        );
        let product = sign_in
            .get("productTokens")
            .and_then(Value::as_object)
            .with_context(|| {
                format!("external sign-in kind {kind} must declare productTokens as a mapping")
            })?;
        let product_client_id = product
            .get("clientId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("external sign-in kind {kind} has no product clientId"))?;
        ensure!(
            product_client_id != client_id,
            "external sign-in kind {kind} must use distinct provider and product clients"
        );
        read_product_scopes(product, kind)?;
    }
    Ok(Value::Object(std::mem::take(development)))
}

fn bind_preview_service_keys(
    functions: &mut Value,
    generated: Value,
    deployment_declaration_digest: &str,
) -> Result<()> {
    let mut authored: SessionFunctionsBlock = serde_json::from_value(functions.clone())
        .context("cannot load the authored Session functions for preview")?;
    let generated: SessionFunctionsBlock = serde_json::from_value(generated)
        .context("cannot load the generated preview service function bindings")?;
    ensure!(
        authored.declaration_digest == generated.declaration_digest
            || authored.declaration_digest.hex() == deployment_declaration_digest,
        "the authored Session function declaration digest must match the checked service.yaml"
    );
    let expected = generated
        .entries
        .iter()
        .filter(|function| function.as_service.is_some());
    let actual = authored
        .entries
        .iter()
        .filter(|function| function.as_service.is_some());
    ensure!(
        actual.clone().count() == expected.count(),
        "the authored Session service functions must match service.yaml"
    );
    for function in actual {
        let authority = function
            .as_service
            .as_ref()
            .expect("filtered service authority");
        let compiled = generated
            .entries
            .iter()
            .find(|entry| entry.id == function.id)
            .and_then(|entry| entry.as_service.as_ref());
        ensure!(
            compiled.is_some_and(|compiled| {
                compiled.role == authority.role
                    && compiled
                        .products
                        .iter()
                        .map(|item| &item.product)
                        .collect::<BTreeSet<_>>()
                        == authority
                            .products
                            .iter()
                            .map(|item| &item.product)
                            .collect::<BTreeSet<_>>()
            }),
            "authored Session service authority for {} must match service.yaml",
            function.id
        );
    }
    ensure!(
        authored.service_identities.len() == generated.service_identities.len(),
        "the authored Session service identities must match the checked preview roles"
    );
    let public_roles: BTreeSet<_> = generated
        .entries
        .iter()
        .filter(|entry| entry.callers.public.is_some())
        .filter_map(|entry| entry.as_service.as_ref().map(|authority| &authority.role))
        .collect();
    for identity in &mut authored.service_identities {
        let local = generated.service_identities.iter()
            .find(|local| local.role == identity.role && local.client_id == identity.client_id)
            .with_context(|| format!("authored Session service client for role {} must match the checked preview client", identity.role))?;
        identity.signing_key_ref = local.signing_key_ref.clone();
        identity.product_signing_keys = local.product_signing_keys.clone();
        if public_roles.contains(&identity.role) {
            identity.required_scopes = local.required_scopes.clone();
        }
    }
    authored.declaration_digest = generated.declaration_digest;
    *functions = serde_json::to_value(authored)?;
    Ok(())
}

fn stand_in_origin(raw: &str) -> Result<String> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "the stand-in issuer must be an exact IPv4 loopback origin"
    );
    Ok(raw.trim_end_matches('/').to_owned())
}

fn replace_secret_references(
    value: &mut Value,
    replacements: &BTreeMap<String, String>,
    used: &mut BTreeSet<String>,
    inside_product_tokens: bool,
) -> Result<()> {
    match value {
        Value::Object(object) => {
            for (name, value) in object {
                // Audience keys are data, including URIs that end in Ref.
                if inside_product_tokens && name == "scopes" {
                    continue;
                }
                if name.ends_with("Ref") {
                    let authored = value
                        .as_str()
                        .with_context(|| format!("{name} must be a secret reference"))?;
                    let generated = replacements
                        .get(authored)
                        .with_context(|| format!("no run secret replaces {name}"))?;
                    ensure!(
                        generated.starts_with("secret:file/")
                            && !generated.contains('\n')
                            && !generated.contains('\r'),
                        "the run replacement for {name} must be a file secret reference"
                    );
                    used.insert(authored.to_owned());
                    *value = json!(generated);
                } else {
                    replace_secret_references(value, replacements, used, name == "productTokens")?;
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                replace_secret_references(value, replacements, used, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const AUTHORED: &str = r#"
apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
listener: {bind: 127.0.0.1:9000, tlsTermination: at-gateway}
checkListener: 127.0.0.1:9001
publicOrigin: https://service.example.test
secretProviders: {file: {root: /run/secrets}}
issuer:
  id: https://issuer.example.test
  authorization: https://issuer.example.test/authorize
  token: https://issuer.example.test/token
  endSession: https://issuer.example.test/logout
  revocation: https://issuer.example.test/revoke
  jwks: https://issuer.example.test/jwks
personAudience: urn:registry:people
modules:
  - {id: records, product: breg, prefix: /records/, audience: urn:registry:records, upstream: {cluster: breg, prefixRewrite: /v1/}}
pages:
  - {prefix: /, signIn: resident}
functions:
  entries:
    lookup:
      callers: {page: {}}
      serviceIdentity: service-reader
  serviceIdentities:
    service-reader: {role: reader, clientId: lookup-service, signingKeyRef: secret:file/authored-function-key}
signIns:
  resident:
    clientId: resident-login
    clientSigningKeyRef: secret:file/authored-provider-key
    scopes: [resident-id]
    identityProvider:
      id: https://identity.example.test
      authorization: https://identity.example.test/authorize
      token: https://identity.example.test/token
      jwks: https://identity.example.test/jwks
    productTokens:
      clientId: resident-product
      signingKeyRef: secret:file/authored-product-key
      scopes: [registry.read]
  staff:
    clientId: staff-login
    clientSecretRef: secret:file/authored-native-secret
    scopes: [staff]
session: {absoluteLifetimeSeconds: 7200}
me: {claims: [sub, resident_id]}
rateLimits: {}
audit: {hashKeyRef: secret:file/authored-audit, path: /var/log/session.jsonl, retentionDays: 90}
"#;

    const DEPLOYMENT_DECLARATION_DIGEST: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn development() -> Value {
        json!({
            "apiVersion": API_VERSION,
            "kind": KIND,
            "listener": {"bind": "127.0.0.1:41000", "tlsTermination": "development-loopback"},
            "checkListener": "127.0.0.1:41001",
            "publicOrigin": "http://127.0.0.1:42000",
            "cookieNamespace": "0123456789abcdef0123456789abcdef",
            "secretProviders": {"file": {"root": "/private/run"}},
            "issuer": {
                "id": "http://127.0.0.1:43000",
                "authorization": "http://127.0.0.1:43000/authorize",
                "token": "http://127.0.0.1:43000/token",
                "endSession": "http://127.0.0.1:43000/logout",
                "revocation": "http://127.0.0.1:43000/revoke",
                "jwks": "http://127.0.0.1:43000/jwks"
            },
            "personAudience": "generated",
            "modules": [], "pages": [], "signIns": {},
            "me": {"claims": ["sub", "rstack_dev_actor"]},
            "audit": {"hashKeyRef": "secret:file/session-audit-key", "path": "/private/run/audit", "retentionDays": 90}
        })
    }

    fn authored(root: &Path, text: &str) -> PathBuf {
        let path = root.join("session.yaml");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn a_retained_provider_must_never_choose_a_new_port_if_metadata_is_lost() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("provider.port");
        write_private(&root.path().join("provider"), b"fixture").unwrap();
        assert!(shared_listener(Some(&path)).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn retained_provider_rebinds_after_shutdown_with_an_existing_connection() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("provider.port");
        // No other test can take the recorded port between two starts.
        let kept = registry_platform_testing::ReservedPort::new();
        let address = kept.address();
        write_private(&path, address.port().to_string().as_bytes()).unwrap();
        let listener = shared_listener(Some(&path)).unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);
        let peer = std::net::TcpStream::connect(address).unwrap();
        let (connection, _) = listener.accept().unwrap();
        assert!(shared_listener(Some(&path)).is_err());
        drop(listener);
        // Keep the accepted connection while the supervisor releases its
        // listener. A restart must use the recorded address or fail closed.
        let resumed = super::super::products::rebind(|| shared_listener(Some(&path)));
        assert_eq!(resumed.local_addr().unwrap(), address);
        drop(resumed);
        drop(connection);
        drop(peer);
        let restarted = super::super::products::rebind(|| shared_listener(Some(&path)));
        assert_eq!(restarted.local_addr().unwrap(), address);
    }

    fn prepared(authored: &Path, run: &Path, retained: &Path) -> PreparedExternalSignIns {
        let bytes = std::fs::read(authored).unwrap();
        prepare_external_sign_ins(
            None,
            authored,
            &registry_platform_config::sha256_uri(&bytes),
            run,
            Some(retained),
            "http://127.0.0.1:45100",
            &BTreeMap::from([
                ("alice".to_owned(), "person-alice".to_owned()),
                ("bob".to_owned(), "person-bob".to_owned()),
            ]),
            &BTreeMap::from([(
                "resident".to_owned(),
                BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
            )]),
        )
        .unwrap()
    }

    #[test]
    fn retained_host_checks_even_the_unshared_applicant_client_but_not_its_port() {
        use super::super::shared_sign_in::check_retained;

        let root = tempfile::tempdir_in("/tmp").unwrap();
        let state = root.path();
        let text = AUTHORED.replace(
            "  staff:\n",
            r#"  applicant:
    clientId: applicant-pages
    clientSigningKeyRef: secret:file/applicant-key
    scopes: [openid]
    identityProvider:
      id: https://applicant.example.test
      authorization: https://applicant.example.test/authorize
      token: https://applicant.example.test/token
      jwks: https://applicant.example.test/jwks
    productTokens:
      clientId: applicant-product
      signingKeyRef: secret:file/applicant-exchange
      scopes: [registry.read]
  staff:
"#,
        );
        let prepare = |run: &str, session: &str| {
            let modules =
                BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]);
            prepare_external_sign_ins(
                Some(&Selection {
                    kind: "resident".into(),
                    owner: None,
                }),
                &authored(state, session),
                &registry_platform_config::sha256_uri(session.as_bytes()),
                &state.join(run),
                Some(&state.join("esignet")),
                "http://127.0.0.1:45100",
                &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
                &BTreeMap::from([
                    ("applicant".to_owned(), modules.clone()),
                    ("resident".to_owned(), modules),
                ]),
            )
            .unwrap()
        };
        let mut first = prepare("first", &text);
        check_retained(state, false, first.shared_identity.as_deref()).unwrap();
        // Keep only the unshared listener to force a different ephemeral port.
        first
            .providers
            .retain(|provider| provider.kind == "applicant");
        let changed = prepare(
            "changed",
            &text.replace("applicant-pages", "another-client"),
        );
        assert_eq!(first.exchanges[0].kind, "applicant");
        assert_ne!(first.exchanges[0].subjects, changed.exchanges[0].subjects);
        assert_eq!(first.exchanges[1].subjects, changed.exchanges[1].subjects);
        assert!(check_retained(state, true, changed.shared_identity.as_deref()).is_err());
        drop(changed);

        let restored = prepare("restored", &text);
        assert_ne!(
            first.provider_bindings["applicant"].issuer,
            restored.provider_bindings["applicant"].issuer
        );
        assert_eq!(first.exchanges[0].subjects, restored.exchanges[0].subjects);
        check_retained(state, true, restored.shared_identity.as_deref()).unwrap();
    }

    #[test]
    fn builds_external_sign_ins_with_authored_product_scope_maps() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED
            .replace("urn:registry:records", "urn:registry:recordsRef")
            .replace(
                "      scopes: [registry.read]",
                "      scopes:\n        urn:registry:recordsRef: [registry.read]",
            );
        let authored = authored(root.path(), &text);
        let digest = registry_platform_config::sha256_uri(text.as_bytes());
        let prepared = prepare_external_sign_ins(
            None,
            &authored,
            &digest,
            &root.path().join("run"),
            None,
            "http://127.0.0.1:45100",
            &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
            &BTreeMap::from([(
                "resident".to_owned(),
                BTreeMap::from([("records".to_owned(), "urn:registry:recordsRef".to_owned())]),
            )]),
        )
        .unwrap();
        assert_eq!(prepared.exchanges.len(), 1);
        assert_eq!(
            prepared.exchanges[0].product_scopes["records"],
            BTreeSet::from(["registry.read".to_owned()]),
        );
        let projected = project(
            &authored,
            Some(&digest),
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &prepared.provider_bindings,
            &prepared.secret_references,
        )
        .unwrap();
        assert_eq!(
            projected["signIns"]["resident"]["productTokens"]["scopes"],
            json!({"urn:registry:recordsRef": ["registry.read"]}),
        );
    }

    #[test]
    fn checked_authored_external_kinds_generate_exact_retained_private_bindings() {
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::tempdir().unwrap();
        let authored = authored(
            root.path(),
            &AUTHORED.replace(
                "    scopes: [staff]\n",
                "    scopes: [staff]\n    identityProvider: null\n",
            ),
        );
        let retained = root.path().join("retained");
        let first_run = root.path().join("run-one");
        let first = prepared(&authored, &first_run, &retained);
        assert!(first.shared_identity.is_none());
        assert_eq!(first.providers.len(), 1);
        assert_eq!(first.exchanges.len(), 1);
        assert_eq!(first.facts.len(), 1);
        assert_eq!(first.native_clients.len(), 1);
        assert_eq!(
            first.native_clients[0].kinds,
            BTreeSet::from(["staff".to_owned()])
        );
        assert_eq!(first.native_clients[0].client.id, "staff-login");
        assert_eq!(first.providers[0].kind, "resident");
        assert!(first.providers[0]
            .listener
            .local_addr()
            .unwrap()
            .ip()
            .is_loopback());
        assert_eq!(
            first.providers[0].issuer.public_key(),
            first.exchanges[0].provider_key
        );
        assert_eq!(first.providers[0].client.id, "resident-login");
        assert_eq!(
            first.providers[0].client.redirect_uri,
            "http://127.0.0.1:45100/session/callback"
        );
        let fact = &first.facts[0];
        assert_eq!(fact.kind, "resident");
        assert_eq!(fact.replaced_provider_id, "https://identity.example.test");
        assert_eq!(first.exchanges[0].provider_client_id, "resident-login");
        assert_eq!(first.exchanges[0].client_id, "resident-product");
        assert_eq!(
            first.exchanges[0].product_scopes,
            BTreeMap::from([(
                "records".to_owned(),
                BTreeSet::from(["registry.read".to_owned()]),
            )])
        );
        assert_eq!(first.secret_references.len(), 4);
        for reference in first.secret_references.values() {
            assert!(registry_platform_config::SecretReference::parse(reference).is_ok());
            let name = reference.strip_prefix("secret:file/").unwrap();
            let metadata = std::fs::metadata(first_run.join(name)).unwrap();
            assert_eq!(metadata.mode() & 0o077, 0);
        }
        let subjects = first.exchanges[0].subjects.clone();
        let provider_key = first.exchanges[0].provider_key.clone();
        drop(first);

        let second_run = root.path().join("run-two");
        let second = prepared(&authored, &second_run, &retained);
        assert_eq!(second.exchanges[0].subjects, subjects);
        assert_ne!(second.exchanges[0].provider_key, provider_key);
        let retained_metadata =
            std::fs::metadata(retained.join("esignet-subject-resident")).unwrap();
        assert_eq!(retained_metadata.mode() & 0o077, 0);
        assert_eq!(retained_metadata.len(), 32);
        assert_eq!(second.secret_references.len(), 4);
        let projection = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &second.provider_bindings,
            &second.secret_references,
        )
        .unwrap();
        assert_eq!(
            projection["signIns"]["resident"]["identityProvider"]["id"],
            second.provider_bindings["resident"].issuer
        );
    }

    #[test]
    fn the_runs_session_store_replaces_the_authored_store_and_keeps_its_lifetimes() {
        let root = tempfile::tempdir().unwrap();
        let authored_store = [
            "secret:file/authored-store-runtime-url",
            "secret:file/authored-store-migration-url",
            "secret:file/authored-store-ca",
            "secret:file/authored-sealing-key-2",
            "secret:file/authored-sealing-key-1",
        ];
        let with_store = AUTHORED.replace(
            "session: {absoluteLifetimeSeconds: 7200}\n",
            &format!(
                "session:\n  absoluteLifetimeSeconds: 7200\n  store:\n    database: {{runtimeUrlRef: {}, migrationUrlRef: {}, caBundleRef: {}}}\n    sealingKeys:\n      current: {{version: 2, keyRef: {}}}\n      previous: {{version: 1, keyRef: {}}}\n",
                authored_store[0], authored_store[1], authored_store[2], authored_store[3], authored_store[4],
            ),
        );
        assert_ne!(with_store, AUTHORED);
        let generated = json!({
            "database": {
                "runtimeUrlRef": "secret:file/session-runtime-url",
                "migrationUrlRef": "secret:file/session-migration-url",
                "transport": "loopback-plaintext",
            },
            "sealingKeys": {"current": {"version": 1, "keyRef": "secret:file/session-sealing-key"}},
        });
        let mut development = development();
        development["session"] = json!({"store": generated});

        // The authored store is the deployment's own: no run material is
        // generated for it, and nothing of it reaches the run's file.
        let stored = authored(root.path(), &with_store);
        let run = root.path().join("run");
        let prepared = prepared(&stored, &run, &root.path().join("retained"));
        assert_eq!(prepared.secret_references.len(), 4);
        for reference in authored_store {
            assert!(!prepared.secret_references.contains_key(reference));
        }
        let projection = project(
            &stored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development.clone(),
            &prepared.provider_bindings,
            &prepared.secret_references,
        )
        .unwrap();
        assert_eq!(
            projection["session"],
            json!({"absoluteLifetimeSeconds": 7200, "store": generated})
        );
        for reference in authored_store {
            assert!(!projection.to_string().contains(reference), "{reference}");
        }

        // A file that sets no session member still keeps the run's store.
        let without_session = authored(
            root.path(),
            &AUTHORED.replace("session: {absoluteLifetimeSeconds: 7200}\n", ""),
        );
        let projection = project(
            &without_session,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development,
            &prepared.provider_bindings,
            &prepared.secret_references,
        )
        .unwrap();
        assert_eq!(projection["session"], json!({"store": generated}));
    }

    #[test]
    fn checked_local_id_with_underscore_prepares_external_sign_in_binding() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED
            .replace(
                "  - {prefix: /, signIn: resident}\n",
                "  - {prefix: /, signIn: citizen_portal}\n",
            )
            .replace("  resident:\n", "  citizen_portal:\n");
        let authored = authored(root.path(), &text);
        let bytes = std::fs::read(&authored).unwrap();
        let prepared = prepare_external_sign_ins(
            None,
            &authored,
            &registry_platform_config::sha256_uri(&bytes),
            &root.path().join("run"),
            Some(&root.path().join("retained")),
            "http://127.0.0.1:45100",
            &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
            &BTreeMap::from([(
                "citizen_portal".to_owned(),
                BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
            )]),
        )
        .expect("a checked local sign-in kind with an underscore is supported");

        assert_eq!(prepared.providers[0].kind, "citizen_portal");
        assert_eq!(prepared.exchanges[0].kind, "citizen_portal");
        assert_eq!(
            prepared.provider_bindings["citizen_portal"].issuer,
            prepared.exchanges[0].provider_issuer
        );
    }

    #[test]
    fn native_sign_in_kinds_sharing_client_registration_are_grouped() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED.replace(
            "  staff:\n",
            "  citizen_portal:\n    clientId: staff-login\n    clientSecretRef: secret:file/authored-native-secret\n    scopes: [citizen]\n  staff:\n",
        );
        let authored = authored(root.path(), &text);
        let prepared = prepared(
            &authored,
            &root.path().join("run"),
            &root.path().join("retained"),
        );
        assert_eq!(
            prepared.native_clients[0].kinds,
            BTreeSet::from(["citizen_portal".to_owned(), "staff".to_owned()])
        );
        assert_eq!(prepared.native_clients.len(), 1);
    }

    #[test]
    fn native_sign_in_kinds_cannot_share_a_client_id_across_secret_references() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED.replace(
            "  staff:\n",
            "  citizen_portal:\n    clientId: staff-login\n    clientSecretRef: secret:file/other-native-secret\n    scopes: [citizen]\n  staff:\n",
        );
        let authored = authored(root.path(), &text);
        let bytes = std::fs::read(&authored).unwrap();
        let error = prepare_external_sign_ins(
            None,
            &authored,
            &registry_platform_config::sha256_uri(&bytes),
            &root.path().join("run"),
            Some(&root.path().join("retained")),
            "http://127.0.0.1:45100",
            &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
            &BTreeMap::from([(
                "resident".to_owned(),
                BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
            )]),
        )
        .err()
        .expect("one native client ID cannot select two secret references");
        assert!(
            error.to_string().contains(
                "native sign-in kinds sharing a clientId must use the same clientSecretRef"
            ),
            "{error:#}"
        );
    }

    #[test]
    fn preparation_refuses_a_changed_checked_session_before_generating_secrets() {
        let root = tempfile::tempdir().unwrap();
        let authored = authored(root.path(), AUTHORED);
        let error = prepare_external_sign_ins(
            None,
            &authored,
            &format!("sha256:{}", "0".repeat(64)),
            &root.path().join("run"),
            None,
            "http://127.0.0.1:45100",
            &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
            &BTreeMap::from([(
                "resident".to_owned(),
                BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
            )]),
        )
        .err()
        .expect("changed authored Session file is refused");
        assert!(error
            .to_string()
            .contains("changed after application preparation"));
        assert!(std::fs::read_dir(root.path().join("run"))
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn preparation_refuses_a_reused_authored_identity_provider_like_session() {
        let root = tempfile::tempdir().unwrap();
        let second = r#"  second:
    clientId: second-login
    clientSigningKeyRef: secret:file/second-provider-key
    scopes: []
    identityProvider:
      id: https://identity.example.test
      authorization: https://identity.example.test/authorize
      token: https://identity.example.test/token
      jwks: https://identity.example.test/jwks
    productTokens:
      clientId: second-product
      signingKeyRef: secret:file/second-product-key
      scopes: [registry.read]
"#;
        let text = AUTHORED.replace("  staff:\n", &format!("{second}  staff:\n"));
        let authored = authored(root.path(), &text);
        let bytes = std::fs::read(&authored).unwrap();
        let captured = super::super::preview::AuthoredSession {
            file: authored.clone(),
            digest: registry_platform_config::sha256_uri(&bytes),
        };
        let check_error = external_sign_in_kinds(&captured)
            .expect_err("check refuses a provider ID reused by two kinds")
            .to_string();
        assert!(
            check_error.contains("platform.session-runtime.reused-identity-provider")
                && check_error.contains("/signIns/second/identityProvider/id"),
            "{check_error}"
        );
        let error = prepare_external_sign_ins(
            None,
            &authored,
            &registry_platform_config::sha256_uri(&bytes),
            &root.path().join("run"),
            None,
            "http://127.0.0.1:45100",
            &BTreeMap::from([("alice".to_owned(), "person-alice".to_owned())]),
            &BTreeMap::from([
                (
                    "resident".to_owned(),
                    BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
                ),
                (
                    "second".to_owned(),
                    BTreeMap::from([("records".to_owned(), "urn:registry:records".to_owned())]),
                ),
            ]),
        )
        .err()
        .expect("Session refuses a provider ID reused by two kinds");
        let error = format!("{error:#}");
        assert!(
            error.contains("platform.session-runtime.reused-identity-provider")
                && error.contains("/signIns/second/identityProvider/id"),
            "{error}"
        );
    }

    #[test]
    fn external_kinds_allow_an_absent_authored_product_issuer() {
        let root = tempfile::tempdir().unwrap();
        let without_issuer = AUTHORED.replace(
            "issuer:\n  id: https://issuer.example.test\n  authorization: https://issuer.example.test/authorize\n  token: https://issuer.example.test/token\n  endSession: https://issuer.example.test/logout\n  revocation: https://issuer.example.test/revoke\n  jwks: https://issuer.example.test/jwks\n",
            "",
        );
        let file = authored(root.path(), &without_issuer);
        let captured = super::super::preview::AuthoredSession {
            digest: registry_platform_config::sha256_uri(without_issuer.as_bytes()),
            file,
        };
        assert_eq!(
            external_sign_in_kinds(&captured).unwrap(),
            BTreeSet::from(["resident".to_owned()])
        );
    }

    #[test]
    fn authored_external_client_secret_is_preserved_for_private_key_jwt_refusal() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED.replace(
            "clientSigningKeyRef: secret:file/authored-provider-key",
            "clientSecretRef: secret:file/authored-provider-key",
        );
        let authored = authored(root.path(), &text);
        let prepared = prepared(
            &authored,
            &root.path().join("run"),
            &root.path().join("retained"),
        );
        let projection = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &prepared.provider_bindings,
            &prepared.secret_references,
        )
        .unwrap();
        assert!(projection["signIns"]["resident"]
            .get("clientSecretRef")
            .is_some());
        assert!(projection["signIns"]["resident"]
            .get("clientSigningKeyRef")
            .is_none());
    }

    fn page_runtime(run: &Path, origin: &str) -> Value {
        use crate::session_run::{PreviewCallContext, SessionRuntime, SIGN_IN};
        use registry_platform_config::DatabaseTransport;

        crate::issuer::Issuer::create(run).unwrap();
        write_private(
            &run.join("function-key"),
            &fresh_material(MaterialKind::PrivateJwk).unwrap(),
        )
        .unwrap();
        let functions = serde_json::from_value(json!({
            "serviceId": "preview",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "entries": {"lookup": {
                "prefix": "/api/functions/lookup",
                "callers": {"page": {"signIns": [SIGN_IN], "roles": []}},
                "asService": {"role": "reader", "products": [{"product": "records", "module": "records"}]},
            }},
            "serviceIdentities": [{
                "role": "reader", "clientId": "lookup-service",
                "signingKeyRef": "secret:file/function-key",
            }],
        })).unwrap();
        let base = development();
        let listener = base["listener"]["bind"].as_str().unwrap().parse().unwrap();
        SessionRuntime {
            run_id: base["cookieNamespace"].as_str().unwrap(),
            call_context: &PreviewCallContext::prepare(run, origin).unwrap(),
            issuer: base["issuer"]["id"].as_str().unwrap(),
            public: listener,
            check: base["checkListener"].as_str().unwrap().parse().unwrap(),
            pass: Some(listener),
            webhook: None,
            store: DatabaseTransport::LoopbackPlaintext,
            person_audience: Some("urn:registry:people"),
            modules: &[],
            scopes: &[],
            functions: Some(&functions),
            review: None,
            function_gateway: None,
        }
        .document(run)
    }

    fn assert_preview_pair(run: &Path, runtime: &Value, origin: &str, other_keys: &[&Path]) {
        use registry_platform_crypto::PrivateJwk;
        use registry_platform_oidc::call_context::{CallContextSigner, CallContextVerifier};

        assert!(runtime["publicOrigin"] == origin);
        assert!(runtime["secretProviders"]["file"]["root"] == json!(run));
        let name = runtime["callContext"]["signingKeyRef"]
            .as_str()
            .and_then(|reference| reference.strip_prefix("secret:file/"))
            .expect("page functions require a run-owned call-context signer");
        assert!(Path::new(name).file_name().is_some_and(|file| file == name));
        let bytes = Zeroizing::new(
            read_private(&run.join(name))
                .ok()
                .flatten()
                .expect("private run key"),
        );
        let key = PrivateJwk::parse(std::str::from_utf8(&bytes).unwrap()).expect("private JWK");
        assert!(key.alg.as_deref() == Some("ES256"));
        let public = key.public();
        let domain = runtime["publicOrigin"].as_str().unwrap();
        let signer = CallContextSigner::from_private_jwk(domain, key).expect("Session signer");
        let thumbprint = public.jkt().unwrap();
        for path in [run.join("issuer-key"), run.join("function-key")]
            .into_iter()
            .chain(other_keys.iter().map(PathBuf::from))
        {
            let other = Zeroizing::new(fs::read(path).unwrap());
            assert!(
                public_key(&other).unwrap().jkt().unwrap() != thumbprint,
                "call-context key must be dedicated"
            );
        }
        let expected = json!({"keys": [public]});
        // The verifier document belongs to the run. Its filename is internal.
        let jwks = fs::read_dir(run)
            .unwrap()
            .find_map(|entry| {
                let entry = entry.unwrap();
                if !entry.file_type().unwrap().is_file() {
                    return None;
                }
                let bytes = Zeroizing::new(fs::read(entry.path()).unwrap());
                (registry_platform_oidc::public_jwks_document(&bytes)
                    .ok()
                    .as_ref()
                    == Some(&expected))
                .then_some(bytes)
            })
            .expect("matching public-only call-context JWKS");
        let verifier =
            CallContextVerifier::from_jwks_bytes(origin, &jwks).expect("preview verifier");
        assert!(signer.trust_domain() == verifier.trust_domain());
    }

    #[test]
    fn synthetic_preview_pair_control() {
        let run = tempfile::tempdir().unwrap();
        let origin = "https://preview.example.test";
        let mut runtime = page_runtime(run.path(), origin);
        let key = fresh_material(MaterialKind::PrivateJwk).unwrap();
        write_private(&run.path().join("control-key"), &key).unwrap();
        runtime["callContext"] = json!({"signingKeyRef": "secret:file/control-key"});
        let jwks = json!({"keys": [public_key(&key).unwrap()]});
        write_private(
            &run.path().join("control-jwks"),
            &serde_json::to_vec(&jwks).unwrap(),
        )
        .unwrap();
        assert_preview_pair(run.path(), &runtime, origin, &[]);
    }

    #[test]
    fn native_page_preview_call_context_uses_the_public_origin() {
        let run = tempfile::tempdir().unwrap();
        let origin = "https://preview.example.test";
        let runtime = page_runtime(run.path(), origin);
        assert_preview_pair(run.path(), &runtime, origin, &[]);
    }

    #[test]
    fn esignet_page_preview_call_context_keeps_the_run_pair() {
        let source = tempfile::tempdir().unwrap();
        let run = tempfile::tempdir().unwrap();
        let base = development();
        let origin = base["publicOrigin"].as_str().unwrap();
        let generated = page_runtime(run.path(), origin);
        let file = authored(source.path(), AUTHORED);
        let mut settings = read_authored(&file, None).unwrap();
        settings["secretProviders"]["file"]["root"] = json!(source.path());
        settings["callContext"] = json!({"signingKeyRef": "secret:file/authored-context"});
        settings["functions"] = generated["functions"].clone();
        settings["functions"]["entries"]["lookup"]["callers"]["page"]["signIns"] =
            json!(["resident"]);
        settings["functions"]["serviceIdentities"][0]["signingKeyRef"] =
            json!("secret:file/authored-function-key");
        fs::write(&file, serde_json::to_vec(&settings).unwrap()).unwrap();
        let authored_key = source.path().join("authored-context");
        let material = fresh_material(MaterialKind::PrivateJwk).unwrap();
        write_private(&authored_key, &material).unwrap();
        let mut refs = BTreeMap::new();
        for name in [
            "provider-key",
            "product-key",
            "function-key",
            "native-secret",
        ] {
            refs.insert(
                format!("secret:file/authored-{name}"),
                format!("secret:file/{name}"),
            );
        }
        for name in ["provider-key", "product-key"] {
            write_private(
                &run.path().join(name),
                &fresh_material(MaterialKind::PrivateJwk).unwrap(),
            )
            .unwrap();
        }
        let projected = project(
            &file,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated.clone(),
            &BTreeMap::from([(
                "resident".to_owned(),
                ProviderBinding {
                    issuer: origin.to_owned(),
                },
            )]),
            &refs,
        )
        .unwrap();
        assert!(projected["callContext"] == generated["callContext"]);
        for entry in fs::read_dir(run.path()).unwrap() {
            let bytes = Zeroizing::new(fs::read(entry.unwrap().path()).unwrap());
            assert!(
                !bytes
                    .windows(material.len())
                    .any(|part| part == material.as_slice()),
                "authored signing material copied into the run"
            );
        }
        assert_preview_pair(
            run.path(),
            &projected,
            origin,
            &[
                &authored_key,
                &run.path().join("provider-key"),
                &run.path().join("product-key"),
            ],
        );
    }

    #[test]
    fn authored_routes_claims_and_clients_survive_only_run_binding_replacement() {
        let root = tempfile::tempdir().unwrap();
        let authored = root.path().join("session.yaml");
        std::fs::write(&authored, AUTHORED).unwrap();
        let before = std::fs::read(&authored).unwrap();
        let projection = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &BTreeMap::from([(
                "resident".to_owned(),
                ProviderBinding {
                    issuer: "http://127.0.0.1:44000".to_owned(),
                },
            )]),
            &BTreeMap::from([
                (
                    "secret:file/authored-provider-key".to_owned(),
                    "secret:file/resident-provider-key".to_owned(),
                ),
                (
                    "secret:file/authored-product-key".to_owned(),
                    "secret:file/resident-product-key".to_owned(),
                ),
                (
                    "secret:file/authored-native-secret".to_owned(),
                    "secret:file/staff-secret".to_owned(),
                ),
                (
                    "secret:file/authored-function-key".to_owned(),
                    "secret:file/function-key".to_owned(),
                ),
            ]),
        )
        .unwrap();
        assert_eq!(std::fs::read(&authored).unwrap(), before);
        let document = projection;
        assert_eq!(document["listener"]["bind"], "127.0.0.1:41000");
        assert_eq!(document["issuer"]["id"], "http://127.0.0.1:43000");
        assert_eq!(document["modules"][0]["id"], "records");
        assert!(document["modules"][0].get("upstream").is_none());
        assert_eq!(document["pages"][0]["signIn"], "resident");
        assert_eq!(document["me"]["claims"], json!(["sub", "resident_id"]));
        assert_eq!(document["session"]["absoluteLifetimeSeconds"], 7200);
        assert_eq!(
            document["signIns"]["resident"]["clientId"],
            "resident-login"
        );
        assert_eq!(
            document["signIns"]["resident"]["identityProvider"]["id"],
            "http://127.0.0.1:44000"
        );
        assert_eq!(
            document["signIns"]["resident"]["clientSigningKeyRef"],
            "secret:file/resident-provider-key"
        );
        assert_eq!(
            document["signIns"]["resident"]["productTokens"]["clientId"],
            "resident-product"
        );
        assert_eq!(
            document["functions"]["serviceIdentities"]["service-reader"]["signingKeyRef"],
            "secret:file/function-key"
        );
        assert_eq!(
            document["signIns"]["resident"]["productTokens"]["scopes"],
            json!(["registry.read"])
        );
    }

    #[test]
    fn preview_function_entries_must_match_served_page_callers() {
        let page = json!({"callers": {"page": {"signIns": ["staff"], "roles": []}}});
        let match_entry = json!({"entries": {"lookup": page.clone()}});
        check_preview_function_entries(Some(&match_entry), [("lookup", false)]).unwrap();
        check_preview_function_entries(None, []).unwrap();
        let unexpected = check_preview_function_entries(Some(&match_entry), []).unwrap_err();
        assert!(unexpected
            .to_string()
            .contains("has no preview page functions"));

        let different = json!({"entries": {"other": page}});
        let error =
            check_preview_function_entries(Some(&different), [("lookup", false)]).unwrap_err();
        assert!(error
            .to_string()
            .contains("Missing Session page callers for lookup."));
        assert!(error.to_string().contains("for other."));

        let without_page = json!({"entries": {"lookup": {"callers": {}}}});
        let error =
            check_preview_function_entries(Some(&without_page), [("lookup", false)]).unwrap_err();
        assert!(error
            .to_string()
            .contains("Missing Session page callers for lookup."));

        let mut retired = match_entry.clone();
        retired["entries"]["lookup"]["callers"]["coordinator"] = json!([]);
        let error =
            check_preview_function_entries(Some(&retired), [("lookup", false)]).unwrap_err();
        assert!(error.to_string().contains("Coordinator is retired"));

        let mut with_machine = match_entry.clone();
        with_machine["entries"]["lookup"]["callers"]["machine"] =
            json!([{"clientId": "local-worker"}]);
        let error =
            check_preview_function_entries(Some(&with_machine), [("lookup", false)]).unwrap_err();
        assert!(error.to_string().contains("machine function"));
        let public = json!({"entries": {"lookup": {"callers": {"public": {}}}}});
        check_preview_function_entries(Some(&public), [("lookup", true)]).unwrap();
        let error = check_preview_function_entries(Some(&public), [("lookup", false)]).unwrap_err();
        assert!(error
            .to_string()
            .contains("Missing Session page callers for lookup."));
        let error =
            check_preview_function_entries(Some(&match_entry), [("lookup", true)]).unwrap_err();
        assert!(error
            .to_string()
            .contains("Missing Session public callers for lookup."));
    }

    #[test]
    fn preview_review_relay_and_authored_source_reads_need_each_other() {
        let with_source = json!([{"sourceReads": {"sourceAudience": "urn:records"}}]);
        check_preview_review_source(Some(&with_source), true).unwrap();
        check_preview_review_source(None, false).unwrap();
        let missing = check_preview_review_source(None, true).unwrap_err();
        assert!(missing.to_string().contains("declares no sourceReads"));
        let unexpected = check_preview_review_source(Some(&with_source), false).unwrap_err();
        assert!(unexpected
            .to_string()
            .contains("has no current-source Casework review binding"));
    }

    #[test]
    fn as_caller_only_functions_require_authored_session_entries() {
        let root = tempfile::tempdir().unwrap();
        let text = AUTHORED.replace(
            "functions:\n  entries:\n    lookup:\n      callers: {page: {}}\n      serviceIdentity: service-reader\n  serviceIdentities:\n    service-reader: {role: reader, clientId: lookup-service, signingKeyRef: secret:file/authored-function-key}\n",
            "",
        );
        assert_ne!(text, AUTHORED);
        let authored = authored(root.path(), &text);
        let prepared = prepared(
            &authored,
            &root.path().join("run"),
            &root.path().join("retained"),
        );
        let mut generated = development();
        generated["functions"] = json!({
            "serviceId": "preview",
            "declarationDigest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entries": {"lookup": {
                "prefix": "/api/functions/lookup",
                "callers": {"page": {"signIns": ["preview"], "roles": []}},
            }},
            "serviceIdentities": [],
        });

        let error = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated,
            &prepared.provider_bindings,
            &prepared.secret_references,
        )
        .expect_err("an omitted authored asCaller-only function block is refused");
        assert!(error
            .to_string()
            .contains("Missing Session page callers for lookup."));
    }

    #[test]
    fn authored_service_functions_project_checked_deployment_to_raw_preview_digest() {
        let root = tempfile::tempdir().unwrap();
        let mut generated = development();
        generated["functions"] = json!({
            "serviceId": "preview",
            "declarationDigest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "entries": {"lookup": {
                "prefix": "/api/functions/lookup",
                "callers": {"page": {"signIns": ["preview"], "roles": []}},
                "asService": {"role": "reader", "products": [{"product": "records", "module": "records"}]},
            }},
            "serviceIdentities": [{
                "role": "reader",
                "clientId": "lookup-service",
                "signingKeyRef": "secret:file/registered-key",
                "productSigningKeys": {"records": {"signingKeyRef": "secret:file/registered-key"}},
                "requiredScopes": {"records": ["registry.read"]},
            }],
        });
        let mut authored = generated.clone();
        authored["functions"]["declarationDigest"] =
            json!("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        authored["signIns"] = json!({"staff": {
            "clientId": "staff-login", "clientSecretRef": "secret:file/staff-client", "scopes": [],
        }});
        authored["functions"]["entries"]["lookup"]["callers"]["page"]["signIns"] = json!(["staff"]);
        authored["functions"]["serviceIdentities"][0]["signingKeyRef"] =
            json!("secret:file/authored-key");
        authored["functions"]["serviceIdentities"][0]
            .as_object_mut()
            .unwrap()
            .remove("productSigningKeys");
        let secrets = BTreeMap::from([
            (
                "secret:file/authored-key".to_owned(),
                "secret:file/otherwise-unregistered-key".to_owned(),
            ),
            (
                "secret:file/staff-client".to_owned(),
                "secret:file/local-staff-client".to_owned(),
            ),
        ]);
        let file = root.path().join("authored.yaml");
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        let projected = project(
            &file,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated.clone(),
            &BTreeMap::new(),
            &secrets,
        )
        .unwrap();
        assert_eq!(
            projected["functions"]["serviceIdentities"],
            generated["functions"]["serviceIdentities"]
        );
        assert_eq!(
            projected["functions"]["declarationDigest"],
            generated["functions"]["declarationDigest"]
        );
        assert_eq!(
            projected["functions"]["entries"]["lookup"]["callers"]["page"]["signIns"],
            json!(["staff"]),
        );

        authored["functions"]["declarationDigest"] =
            generated["functions"]["declarationDigest"].clone();
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        let raw = project(
            &file,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated.clone(),
            &BTreeMap::new(),
            &secrets,
        )
        .expect("the exact generated raw declaration digest remains valid");
        assert_eq!(
            raw["functions"]["declarationDigest"],
            generated["functions"]["declarationDigest"]
        );

        authored["functions"]["declarationDigest"] =
            json!("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        let error = project(
            &file,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated.clone(),
            &BTreeMap::new(),
            &secrets,
        )
        .expect_err("an unrelated declaration digest is refused");
        assert!(
            error
                .to_string()
                .contains("function declaration digest must match"),
            "{error:#}"
        );

        authored["functions"]["declarationDigest"] =
            json!("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        authored["functions"]["serviceIdentities"][0]["clientId"] = json!("other-client");
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        let error = project(
            &file,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            generated,
            &BTreeMap::new(),
            &secrets,
        )
        .expect_err("an unrelated service client remains refused");
        assert!(error.to_string().contains("client"), "{error:#}");
    }

    #[test]
    fn every_authored_secret_and_external_kind_needs_an_exact_run_binding() {
        let root = tempfile::tempdir().unwrap();
        let authored = root.path().join("session.yaml");
        std::fs::write(&authored, AUTHORED).unwrap();
        let missing = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .expect_err("unbound authored keys are refused");
        assert!(missing.to_string().contains("run secret"));
    }

    #[test]
    fn a_native_only_file_starts_no_stand_in_and_keeps_authored_me_defaults() {
        let root = tempfile::tempdir().unwrap();
        let authored = root.path().join("session.yaml");
        std::fs::write(
            &authored,
            AUTHORED
                .replace(
                    "    identityProvider:\n      id: https://identity.example.test\n      authorization: https://identity.example.test/authorize\n      token: https://identity.example.test/token\n      jwks: https://identity.example.test/jwks\n    productTokens:\n      clientId: resident-product\n      signingKeyRef: secret:file/authored-product-key\n      scopes: [registry.read]\n",
                    "",
                )
                .replace("me: {claims: [sub, resident_id]}\n", ""),
        )
        .unwrap();
        let projection = project(
            &authored,
            None,
            DEPLOYMENT_DECLARATION_DIGEST,
            development(),
            &BTreeMap::new(),
            &BTreeMap::from([
                (
                    "secret:file/authored-provider-key".to_owned(),
                    "secret:file/resident-provider-key".to_owned(),
                ),
                (
                    "secret:file/authored-native-secret".to_owned(),
                    "secret:file/staff-secret".to_owned(),
                ),
                (
                    "secret:file/authored-function-key".to_owned(),
                    "secret:file/function-key".to_owned(),
                ),
            ]),
        )
        .unwrap();
        assert!(projection["signIns"]["resident"]
            .get("identityProvider")
            .is_none());
        assert!(projection.get("me").is_none());
    }
}
