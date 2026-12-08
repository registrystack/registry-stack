// SPDX-License-Identifier: Apache-2.0

//! Bind the authored Session module routes and audiences to the local preview.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::{esignet_run, preview::AuthoredSession};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Module {
    id: String,
    product: String,
    prefix: String,
    audience: String,
    sign_ins: Option<Vec<String>>,
    upstream: Option<Upstream>,
    source_reads: Option<SourceReads>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Upstream {
    prefix_rewrite: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceReads {
    source_audience: String,
    source_profiles: BTreeMap<String, String>,
}

pub(super) struct ProductBinding<'a> {
    pub(super) id: &'a str,
    pub(super) key: &'a str,
    pub(super) kind: &'a str,
    pub(super) audience: &'a str,
    pub(super) admits_people: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ModuleRoute {
    product: String,
    #[serde(skip)]
    kind: String,
    prefix: String,
    rewrite: Option<String>,
    sign_ins: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
pub(super) struct JourneyBinding {
    pub(super) issuer_origin: String,
    pub(super) sign_in_return: String,
    pub(super) casework_prefix: String,
    pub(super) casework_rewrite: Option<String>,
    pub(super) external: bool,
}

pub(super) struct ModuleBindings {
    pub(super) routes: Vec<ModuleRoute>,
    pub(super) audiences: BTreeMap<String, BTreeMap<String, String>>,
    pub(super) service_only_module_ids: BTreeSet<String>,
}

pub(super) fn load_modules(
    authored: &AuthoredSession,
    inventory: &[ProductBinding<'_>],
) -> Result<ModuleBindings> {
    let document = esignet_run::read_authored_document(&authored.file, Some(&authored.digest))?;
    let bindings = bind_modules(&document.to_json_value(), inventory)?;
    for (kind, products) in &bindings.audiences {
        esignet_run::scopes_by_product(&document, kind, products)?;
    }
    Ok(bindings)
}

fn bind_modules(document: &Value, inventory: &[ProductBinding<'_>]) -> Result<ModuleBindings> {
    let sign_ins = document["signIns"]
        .as_object()
        .context("the Session file must declare signIns as a mapping")?;
    let mut audiences = sign_ins
        .iter()
        .filter(|(_, sign_in)| {
            sign_in
                .get("identityProvider")
                .is_some_and(|provider| !provider.is_null())
        })
        .map(|(kind, _)| (kind.clone(), BTreeMap::new()))
        .collect::<BTreeMap<_, _>>();
    let modules: Vec<Module> = serde_json::from_value(document["modules"].clone())
        .context("the Session preview must declare product modules")?;
    let mut routes = Vec::with_capacity(modules.len());
    let mut service_only_module_ids = BTreeSet::new();
    for module in modules {
        let audience = if module.audience == "person" {
            document["personAudience"]
                .as_str()
                .context("the Session preview must declare personAudience")?
        } else {
            &module.audience
        };
        let mut matching = inventory
            .iter()
            .filter(|entry| entry.kind == module.product && entry.audience == audience);
        let entry = matching.next().with_context(|| {
            format!(
                "Session module {} has no local product with its audience",
                module.id
            )
        })?;
        ensure!(
            matching.next().is_none(),
            "Session module {} has an ambiguous local product",
            module.id
        );
        ensure!(
            module.source_reads.is_none() || module.product == "casework",
            "Session module {} has sourceReads outside Casework",
            module.id
        );
        if !entry.admits_people {
            service_only_module_ids.insert(module.id.clone());
        }
        for (kind, products) in &mut audiences {
            let admitted = entry.admits_people
                && module
                    .sign_ins
                    .as_ref()
                    .is_none_or(|kinds| kinds.contains(kind));
            if admitted {
                products.insert(entry.key.to_owned(), entry.audience.to_owned());
            }
            let Some(reads) = module.source_reads.as_ref() else {
                continue;
            };
            if !admitted || !reads.source_profiles.contains_key(kind) {
                continue;
            }
            let source_audience = if reads.source_audience == "person" {
                document["personAudience"]
                    .as_str()
                    .context("the Session preview must declare personAudience")?
            } else {
                &reads.source_audience
            };
            let mut sources = inventory.iter().filter(|entry| {
                entry.kind == "breg" && entry.audience == source_audience && entry.admits_people
            });
            let source = sources.next().with_context(|| {
                format!(
                    "Session module {} has no local BReg source with its source audience",
                    module.id
                )
            })?;
            ensure!(
                sources.next().is_none(),
                "Session module {} has an ambiguous local BReg source",
                module.id
            );
            products.insert(source.key.to_owned(), source.audience.to_owned());
        }
        if entry.admits_people {
            routes.push(ModuleRoute {
                product: entry.id.to_owned(),
                kind: entry.kind.to_owned(),
                prefix: module.prefix,
                rewrite: module.upstream.and_then(|upstream| upstream.prefix_rewrite),
                sign_ins: module.sign_ins,
            });
        }
    }
    Ok(ModuleBindings {
        routes,
        audiences,
        service_only_module_ids,
    })
}

pub(super) fn casework_journey(
    document: &Value,
    routes: &[ModuleRoute],
    providers: &BTreeMap<String, esignet_run::ProviderBinding>,
    casework_product: &str,
    native_issuer: &str,
) -> Result<JourneyBinding> {
    let sign_ins = document["signIns"]
        .as_object()
        .context("the effective Session file must declare signIns as a mapping")?;
    let pages = document["pages"]
        .as_array()
        .context("the effective Session file must declare pages as a list")?;
    let casework = routes
        .iter()
        .filter(|route| route.kind == "casework" && route.product == casework_product)
        .collect::<Vec<_>>();
    ensure!(
        !casework.is_empty(),
        "the effective Session has no checked module for local Casework product {casework_product}"
    );

    let mut candidates = Vec::new();
    for page in pages {
        let Some(prefix) = page.get("prefix").and_then(Value::as_str) else {
            continue;
        };
        let Some(kind) = page.get("signIn").and_then(Value::as_str) else {
            continue;
        };
        if !sign_ins.contains_key(kind) {
            continue;
        }
        for route in &casework {
            if route
                .sign_ins
                .as_ref()
                .is_none_or(|kinds| kinds.iter().any(|admitted| admitted == kind))
            {
                candidates.push((*route, prefix, kind));
            }
        }
    }
    ensure!(
        !candidates.is_empty(),
        "the effective Session has no sign-in page admitted by its Casework module"
    );
    let preferred = candidates
        .iter()
        .copied()
        .filter(|(_, prefix, _)| *prefix == "/")
        .collect::<Vec<_>>();
    let candidates = if preferred.is_empty() {
        &candidates
    } else {
        &preferred
    };
    ensure!(
        candidates.len() == 1,
        "the effective Session has ambiguous Casework journey landing pages"
    );
    let (route, sign_in_return, kind) = candidates[0];
    let sign_in = sign_ins[kind]
        .as_object()
        .with_context(|| format!("effective sign-in kind {kind} must be a mapping"))?;
    let (issuer_origin, external) = if let Some(provider) = sign_in
        .get("identityProvider")
        .filter(|provider| !provider.is_null())
    {
        let binding = providers.get(kind).with_context(|| {
            format!("external sign-in kind {kind} has no generated provider binding")
        })?;
        ensure!(
            provider.get("id").and_then(Value::as_str) == Some(binding.issuer.as_str()),
            "external sign-in kind {kind} does not use its generated provider binding"
        );
        (fixed_provider_origin(&binding.issuer)?, true)
    } else {
        (native_issuer.to_owned(), false)
    };
    Ok(JourneyBinding {
        issuer_origin,
        sign_in_return: sign_in_return.to_owned(),
        casework_prefix: route.prefix.clone(),
        casework_rewrite: route.rewrite.clone(),
        external,
    })
}

fn fixed_provider_origin(value: &str) -> Result<String> {
    let parsed = Url::parse(value).context("the generated provider binding is not a URL")?;
    let origin = parsed.origin().ascii_serialization();
    ensure!(
        parsed.scheme() == "http"
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.port().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.path() == "/"
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && value == origin,
        "the generated provider binding is not an exact fixed loopback origin"
    );
    Ok(origin)
}

/// Expose only known, value-free authentication messages from the owner's logs.
pub(super) fn add_status(root: &Path, report: &mut Value) -> Result<()> {
    if report["externalSignIns"].as_array().is_none() {
        return Ok(());
    }
    let logs = root.join("logs");
    let supervisor = logs.join("supervisor.log");
    let gateway = logs.join("application-runtime.log");
    let session = logs.join("session-runtime.log");
    let mut failures = Vec::new();
    for event in authentication_events(&recent(&supervisor)?) {
        failures.push(serde_json::json!({"phase": event, "log": supervisor}));
    }
    if recent(&gateway)?
        .lines()
        .any(|line| line == "eSignet preview refused at product call.")
    {
        failures.push(serde_json::json!({"phase": "product call", "log": gateway}));
    }
    let session_messages = [
        ("callback", "a sign-in callback carried the wrong state"),
        (
            "callback",
            "a sign-in callback named no issuer or another one",
        ),
        (
            "authorization",
            "the issuer returned an error instead of a code",
        ),
        (
            "code redemption",
            "the authorization code could not be redeemed",
        ),
        (
            "code redemption or ID token",
            "the authorization code or the ID token was refused",
        ),
    ];
    let latest_session = recent(&session)?;
    for (phase, message) in session_messages {
        if latest_session.lines().any(|line| line.ends_with(message)) {
            failures.push(serde_json::json!({"phase": phase, "message": message, "log": session}));
        }
    }
    if !failures.is_empty() {
        report["externalSignInFailures"] = serde_json::json!(failures);
    }
    Ok(())
}

fn authentication_events(log: &str) -> impl Iterator<Item = &'static str> + '_ {
    [
        (
            "authorization",
            "development eSignet stand-in refusal: authorization request",
        ),
        (
            "person selection",
            "development eSignet stand-in refusal: person selection",
        ),
        (
            "client authentication",
            "development eSignet stand-in refusal: client authentication",
        ),
        (
            "code validation",
            "development eSignet stand-in refusal: authorization code validation",
        ),
        (
            "ID token issuance",
            "development eSignet stand-in refusal: ID token issuance",
        ),
        (
            "exchange client authentication",
            "development eSignet product exchange refusal: client authentication",
        ),
        (
            "exchange ID token validation",
            "development eSignet product exchange refusal: ID token validation",
        ),
        (
            "exchange request validation",
            "development eSignet product exchange refusal: request validation",
        ),
        (
            "exchange token issuance",
            "development eSignet product exchange refusal: token issuance",
        ),
    ]
    .into_iter()
    .filter_map(|(phase, message)| log.lines().any(|line| line == message).then_some(phase))
}

fn recent(path: &Path) -> Result<String> {
    const MAX_BYTES: u64 = 64 * 1024;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(error).context("cannot open the owner-only preview sign-in log"),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o077 == 0,
        "the preview sign-in log is not an owner-only regular file"
    );
    let start = metadata.len().saturating_sub(MAX_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut buffer = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut buffer)?;
    let text = String::from_utf8_lossy(&buffer);
    if start == 0 {
        Ok(text.into_owned())
    } else {
        Ok(text
            .split_once('\n')
            .map_or("", |(_, whole_lines)| whole_lines)
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sign_in_status_reads_only_fixed_phase_messages() {
        let log = "untrusted prefix development eSignet stand-in refusal: ID token issuance\n\
                   development eSignet stand-in refusal: client authentication\n\
                   development eSignet stand-in refusal: client authentication\n";
        assert_eq!(
            authentication_events(log).collect::<Vec<_>>(),
            ["client authentication"]
        );
    }

    #[test]
    fn authored_modules_keep_their_path_rewrites_and_scope_each_sign_in() {
        let document = json!({
            "personAudience": "urn:products:registry",
            "signIns": {"applicant": {"identityProvider": {}}, "reviewer": {"identityProvider": {}}, "staff": {"identityProvider": null}},
            "modules": [
                {"id": "records", "product": "breg", "audience": "person", "prefix": "/api/records/",
                 "upstream": {"cluster": "registry", "prefixRewrite": "/v1/"}},
                {"id": "review", "product": "casework", "audience": "urn:products:cases",
                 "prefix": "/api/review/", "signIns": ["reviewer"]}
            ]
        });
        let inventory = [
            ProductBinding {
                id: "registrations",
                key: "breg",
                kind: "breg",
                audience: "urn:products:registry",
                admits_people: true,
            },
            ProductBinding {
                id: "cases",
                key: "casework",
                kind: "casework",
                audience: "urn:products:cases",
                admits_people: true,
            },
        ];
        let routes = bind_modules(&document, &inventory).unwrap();
        assert_eq!(routes.routes[0].product, "registrations");
        assert_eq!(routes.routes[0].prefix, "/api/records/");
        assert_eq!(routes.routes[0].rewrite.as_deref(), Some("/v1/"));
        assert_eq!(
            routes.audiences["applicant"],
            BTreeMap::from([("breg".to_owned(), "urn:products:registry".to_owned()),])
        );
        assert_eq!(routes.audiences["reviewer"].len(), 2);
        assert!(!routes.audiences.contains_key("staff"));

        let mut wrong_audience = document;
        wrong_audience["modules"][0]["audience"] = json!("urn:products:cases");
        assert!(bind_modules(&wrong_audience, &inventory).is_err());
    }

    #[test]
    fn casework_source_reads_add_the_source_audience_without_widening_its_browser_route() {
        let document = json!({
            "personAudience": "urn:products:registry",
            "signIns": {
                "applicant": {"identityProvider": {}},
                "reviewer": {"identityProvider": {}}
            },
            "modules": [
                {
                    "id": "records", "product": "breg", "audience": "person",
                    "prefix": "/registry/", "signIns": ["applicant"],
                    "upstream": {"cluster": "registry"}
                },
                {
                    "id": "review", "product": "casework", "audience": "urn:products:cases",
                    "prefix": "/review/", "signIns": ["reviewer"],
                    "sourceReads": {
                        "sourceAudience": "person",
                        "sourceProfiles": {"reviewer": "reviewer"},
                        "upstream": "registry"
                    }
                }
            ]
        });
        let inventory = [
            ProductBinding {
                id: "registrations",
                key: "breg",
                kind: "breg",
                audience: "urn:products:registry",
                admits_people: true,
            },
            ProductBinding {
                id: "cases",
                key: "casework",
                kind: "casework",
                audience: "urn:products:cases",
                admits_people: true,
            },
        ];

        let bindings = bind_modules(&document, &inventory).unwrap();
        assert_eq!(
            bindings.audiences["reviewer"],
            BTreeMap::from([
                ("breg".to_owned(), "urn:products:registry".to_owned()),
                ("casework".to_owned(), "urn:products:cases".to_owned()),
            ])
        );
        assert_eq!(
            bindings.routes[0].sign_ins.as_deref(),
            Some(["applicant".to_owned()].as_slice())
        );

        let mut service_only_source = inventory;
        service_only_source[0].admits_people = false;
        let error = bind_modules(&document, &service_only_source)
            .err()
            .expect("sourceReads cannot turn an asService-only BReg into person authority");
        assert!(
            error.to_string().contains("no local BReg source"),
            "{error:#}"
        );

        service_only_source[0].admits_people = true;
        service_only_source[1].admits_people = false;
        let bindings = bind_modules(&document, &service_only_source).unwrap();
        assert!(
            bindings.audiences["reviewer"].is_empty(),
            "an asService-only Casework module cannot add its BReg source to a person exchange"
        );
    }

    #[test]
    fn casework_journey_uses_admitted_external_page_and_vetted_provider() {
        let document = json!({
            "signIns": {
                "applicant": {},
                "reviewer": {"identityProvider": {
                    "id": "http://127.0.0.1:4100",
                    "authorization": "http://127.0.0.1:4100/authorize",
                    "token": "http://127.0.0.1:4100/token",
                    "jwks": "http://127.0.0.1:4100/jwks"
                }}
            },
            "pages": [
                {"prefix": "/", "signIn": "applicant"},
                {"prefix": "/apply/", "signIn": "reviewer"}
            ]
        });
        let routes = [ModuleRoute {
            product: "cases".to_owned(),
            kind: "casework".to_owned(),
            prefix: "/facility-review/".to_owned(),
            rewrite: Some("/v1/".to_owned()),
            sign_ins: Some(vec!["reviewer".to_owned()]),
        }];
        let providers = BTreeMap::from([(
            "reviewer".to_owned(),
            esignet_run::ProviderBinding {
                issuer: "http://127.0.0.1:4100".to_owned(),
            },
        )]);

        let binding = casework_journey(
            &document,
            &routes,
            &providers,
            "cases",
            "http://127.0.0.1:4200",
        )
        .unwrap();

        assert_eq!(binding.issuer_origin, "http://127.0.0.1:4100");
        assert_eq!(binding.sign_in_return, "/apply/");
        assert_eq!(binding.casework_prefix, "/facility-review/");
        assert_eq!(binding.casework_rewrite.as_deref(), Some("/v1/"));
        assert!(binding.external);
    }

    #[test]
    fn casework_journey_keeps_selected_native_default_with_external_adjacent() {
        let document = json!({
            "signIns": {
                "staff": {"identityProvider": null},
                "reviewer": {"identityProvider": {"id": "http://127.0.0.1:4100"}}
            },
            "pages": [
                {"prefix": "/apply/", "signIn": "reviewer"},
                {"prefix": "/", "signIn": "staff"}
            ]
        });
        let routes = [ModuleRoute {
            product: "cases".to_owned(),
            kind: "casework".to_owned(),
            prefix: "/cases/".to_owned(),
            rewrite: None,
            sign_ins: None,
        }];
        let providers = BTreeMap::from([(
            "reviewer".to_owned(),
            esignet_run::ProviderBinding {
                issuer: "http://127.0.0.1:4100".to_owned(),
            },
        )]);

        let binding = casework_journey(
            &document,
            &routes,
            &providers,
            "cases",
            "http://127.0.0.1:4200",
        )
        .unwrap();

        assert_eq!(binding.issuer_origin, "http://127.0.0.1:4200");
        assert_eq!(binding.sign_in_return, "/");
        assert!(!binding.external);
    }

    #[test]
    fn casework_journey_refuses_missing_or_ambiguous_admitted_pages() {
        let mut document = json!({
            "signIns": {"reviewer": {}},
            "pages": [{"prefix": "/apply/", "signIn": "applicant"}]
        });
        let routes = [ModuleRoute {
            product: "cases".to_owned(),
            kind: "casework".to_owned(),
            prefix: "/cases/".to_owned(),
            rewrite: None,
            sign_ins: Some(vec!["reviewer".to_owned()]),
        }];
        let missing = casework_journey(
            &document,
            &routes,
            &BTreeMap::new(),
            "cases",
            "http://127.0.0.1:4200",
        )
        .unwrap_err();
        assert!(missing
            .to_string()
            .contains("no sign-in page admitted by its Casework module"));

        document["pages"] = json!([
            {"prefix": "/apply/", "signIn": "reviewer"},
            {"prefix": "/review/", "signIn": "reviewer"}
        ]);
        let ambiguous = casework_journey(
            &document,
            &routes,
            &BTreeMap::new(),
            "cases",
            "http://127.0.0.1:4200",
        )
        .unwrap_err();
        assert!(ambiguous
            .to_string()
            .contains("ambiguous Casework journey landing pages"));
    }
}
