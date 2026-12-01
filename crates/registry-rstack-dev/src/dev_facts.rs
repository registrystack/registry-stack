// SPDX-License-Identifier: Apache-2.0
//! Project-owned identity facts used when resolving development roles.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context, Result};
use registry_platform_config::identity_facts::{
    self, AccessProfile, ActorKind, Admission, ClaimType, IdentityFacts,
};
use registry_platform_yaml::{Reader, MAXIMUM_DOCUMENT_BYTES};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    plan::{self, Plan, Product, ProductPlan},
    product_tool,
    products::{child_command, inspection_failed, issuer_set, tool_report, wait_for_tool},
    signals, write_private,
};

pub(super) struct DevFacts {
    pub facts: IdentityFacts,
    /// A named claim derived from the synthetic subject by the product's issuer path.
    pub principal_claims: BTreeMap<String, String>,
}

/// Query validated product contracts offline. The temporary runtime
/// configurations supply only the issuer context and mock paths needed by the
/// owning tools, which read no database, endpoint, or secret.
pub(super) fn load(
    root: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    products: &[ProductPlan],
    clients: &BTreeSet<String>,
    completion_destination: Option<&str>,
) -> Result<BTreeMap<String, DevFacts>> {
    let scratch = tempfile::tempdir()?;
    let scratch_root = scratch.path().canonicalize()?;
    let terminate = signals()?;
    let issuer = if issuer == "run" {
        "https://identity.dev-facts.example.test"
    } else {
        issuer
    };
    let mut facts = BTreeMap::new();
    for (index, plan) in products
        .iter()
        .enumerate()
        .filter(|(_, plan)| plan.product.verifies_tokens())
    {
        let product = plan.product;
        let field = format!("/products/{index}/project");
        let facts_result = (|| {
            let project = root.join(&plan.project).canonicalize()?;
            ensure!(
                project.starts_with(root) && project.is_dir(),
                "a development product must be a directory inside the project"
            );
            let tool = product_tool(product)?;
            load_product_facts(
                &tool,
                plan,
                &project,
                &scratch_root,
                issuer,
                external_jwks_uri,
                clients,
                completion_destination,
                &terminate,
            )
        })();
        let result = facts_result.map_err(|error: anyhow::Error| {
            if error.is::<plan::SemanticRefusal>() {
                return error;
            }
            if let Some(refused) = error.downcast_ref::<NativeRefusal>() {
                return plan::SemanticRefusal::new(
                    &field,
                    format!("The owning {} tool refused this project's identity facts ({}).", product.name(), refused.codes),
                    "Run the owning product check on this project and inspect its identity-facts diagnostics.",
                ).into();
            }
            inspection_failed(product, &field, "inspect the project for development identity facts", error, &terminate)
        })?;
        ensure!(
            facts.insert(product.name().to_owned(), result).is_none(),
            "a development product kind is listed more than once"
        );
    }
    Ok(facts)
}

#[allow(clippy::too_many_arguments)]
fn load_product_facts(
    tool: &Path,
    plan: &ProductPlan,
    project: &Path,
    scratch: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    clients: &BTreeSet<String>,
    completion_destination: Option<&str>,
    terminate: &AtomicBool,
) -> Result<DevFacts> {
    let product = plan.product;
    if product == Product::Breg {
        let report = checked_report(
            tool,
            product,
            "explain",
            &[OsStr::new("access"), project.as_os_str()],
            terminate,
        )?;
        return breg_explanation(&report["explanation"], issuer, &plan.audience);
    }
    let file = scratch.join(format!("{}-identity-facts.yaml", product.name()));
    native_facts(
        tool,
        plan,
        project,
        scratch,
        issuer,
        external_jwks_uri,
        clients,
        completion_destination,
        &file,
        terminate,
    )?;
    let bytes = plan::read(&file, MAXIMUM_DOCUMENT_BYTES as u64)?;
    let facts = identity_facts::read(&file.to_string_lossy(), &bytes)?;
    ensure!(
        facts.product == product.name(),
        "the owning tool wrote facts for a different product"
    );
    ensure!(
        facts.issuer == issuer && facts.audience == plan.audience,
        "the owning tool wrote facts for a different issuer or audience"
    );
    let principal_claims = if product == Product::Casework {
        let report = checked_report(tool, product, "explain", &[project.as_os_str()], terminate)?;
        principals(&report)?
    } else {
        BTreeMap::new()
    };
    Ok(DevFacts {
        facts,
        principal_claims,
    })
}

#[derive(Debug, thiserror::Error)]
#[error("{codes}")]
struct NativeRefusal {
    codes: String,
}

fn checked_report(
    tool: &Path,
    product: Product,
    command: &str,
    args: &[&OsStr],
    terminate: &AtomicBool,
) -> Result<Value> {
    let (status, report) = tool_report(tool, product.name(), command, args, terminate)?;
    if !status.success() {
        let codes: Vec<_> = report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|diagnostic| diagnostic["code"].as_str())
            .filter(|code| {
                code.len() <= 128
                    && code.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                    })
            })
            .collect();
        let codes = if codes.is_empty() {
            "no diagnostic code".to_owned()
        } else {
            codes.join(", ")
        };
        if status.code() == Some(1) {
            return Err(NativeRefusal { codes }.into());
        }
        return Err(anyhow!(
            "the {} {} command could not complete ({codes})",
            product.name(),
            command
        ));
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn native_facts(
    tool: &Path,
    plan: &ProductPlan,
    project: &Path,
    scratch: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    clients: &BTreeSet<String>,
    completion_destination: Option<&str>,
    output: &Path,
    terminate: &AtomicBool,
) -> Result<()> {
    let product = plan.product;
    let package = scratch.join(format!("{}-package", product.name()));
    if matches!(product, Product::Messaging | Product::Scheduling) {
        checked_report(
            tool,
            product,
            "package",
            &[
                project.as_os_str(),
                OsStr::new("--output"),
                package.as_os_str(),
            ],
            terminate,
        )?;
    }
    let runtime = scratch.join(format!("{}-runtime.yaml", product.name()));
    let config_file = if product == Product::Evidence {
        evidence_target(project, scratch, issuer, external_jwks_uri, &plan.audience)?
    } else {
        let config = runtime_for_facts(
            plan,
            project,
            scratch,
            &package,
            issuer,
            clients,
            completion_destination,
        )?;
        write_private(&runtime, &serde_json::to_vec(&config)?)?;
        runtime
    };
    let mut args = vec![OsStr::new("identity-facts")];
    if matches!(
        product,
        Product::Casework
            | Product::Documents
            | Product::Adapter
            | Product::Render
            | Product::Evidence
    ) {
        args.push(project.as_os_str());
    }
    let flag = if product == Product::Evidence {
        "--target"
    } else {
        "--runtime-config"
    };
    args.extend([
        OsStr::new(flag),
        config_file.as_os_str(),
        OsStr::new("--output"),
        output.as_os_str(),
    ]);
    if product == Product::Render {
        // Render's writer emits a human receipt. The file is the facts contract.
        let mut child = child_command(tool)
            .arg("generate")
            .args(&args)
            .stdout(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = wait_for_tool(&mut child, || {
            ensure!(
                !terminate.load(Ordering::Relaxed),
                "development product inspection was interrupted"
            );
            ensure!(Instant::now() < deadline, "Render identity facts timed out");
            Ok(())
        })?;
        ensure!(
            status.success(),
            "Render refused the development facts input"
        );
    } else {
        checked_report(tool, product, "generate", &args, terminate)?;
    }
    Ok(())
}

fn evidence_target(
    project: &Path,
    scratch: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    audience: &str,
) -> Result<std::path::PathBuf> {
    let source = plan::resolve_file_inside(
        project,
        Path::new("local-target.yaml"),
        "/products",
        "Evidence local target",
    )?;
    let mut target = read_project_document(&source)?;
    let relative = target["authority"]
        .as_str()
        .context("the Evidence target names no authority file")?;
    let root = source.parent().expect("target within project has a parent");
    let authority = plan::resolve_file_inside(
        root,
        Path::new(relative),
        "/products",
        "Evidence local authority",
    )?;
    let projected_authority = "evidence-authority.yaml";
    write_private(
        &scratch.join(projected_authority),
        &plan::read(&authority, MAXIMUM_DOCUMENT_BYTES as u64)?,
    )?;
    target["authority"] = json!(projected_authority);
    let managed_jwks = format!("{}/oauth2/jwks", issuer.trim_end_matches('/'));
    super::products::evidence::configure_run_oidc(
        &mut target["authentication"]["oidc"],
        issuer,
        external_jwks_uri.unwrap_or(&managed_jwks),
        audience,
        external_jwks_uri.is_some(),
    )?;
    let path = scratch.join("evidence-target.yaml");
    write_private(&path, &serde_json::to_vec(&target)?)?;
    Ok(path)
}

fn runtime_for_facts(
    plan: &ProductPlan,
    project: &Path,
    scratch: &Path,
    package: &Path,
    issuer: &str,
    clients: &BTreeSet<String>,
    completion_destination: Option<&str>,
) -> Result<Value> {
    let product = plan.product;
    let version = format!(
        "id.registrystack.org/formats/{}/runtime/v1alpha1",
        product.name()
    );
    let secret_providers = json!({"file": {"root": scratch}});
    let database = json!({"runtimeUrlRef": "secret:file/runtime-url", "migrationUrlRef": "secret:file/migration-url"});
    let listener = json!({"bind": "127.0.0.1:1", "tlsTermination": "loopback-plaintext"});
    let audit = json!({"destination": "file", "path": scratch.join("audit.jsonl"), "hashKeyRef": "secret:file/audit-key", "hashKeyCustody": "development-generated"});
    let admission = match product {
        Product::Messaging | Product::Documents => json!("from-package"),
        Product::Coordinator => json!("from-access-profiles"),
        Product::Casework => json!("unrestricted"),
        _ => json!(clients),
    };
    let mut oidc =
        json!({"issuer": issuer, "audience": plan.audience, "allowedClients": admission});
    if product == Product::Casework {
        oidc["maximumTokenLifetimeSeconds"] = json!(super::issuer::TOKEN_LIFETIME_SECONDS);
    }
    let authentication = json!({"oidc": issuer_set(oidc.clone())});
    let kind = match product {
        Product::Casework => "CaseworkRuntimeConfig",
        Product::Messaging => "MessagingRuntimeConfig",
        Product::Documents => "DocumentsRuntimeConfig",
        Product::Scheduling => "SchedulingRuntimeConfig",
        Product::Coordinator => "CoordinatorRuntimeConfig",
        Product::Adapter => "AdapterRuntimeConfig",
        Product::Render => "RenderRuntimeConfig",
        _ => unreachable!("product writes facts without a temporary runtime"),
    };
    let mut config = json!({
        "apiVersion": version, "kind": kind, "secretProviders": secret_providers,
        "database": database, "package": {"root": package}, "listener": listener,
        "audit": audit, "identity": {"databaseId": "dev-facts"}, "authentication": authentication,
    });
    match product {
        Product::Casework => {
            if let Some(runtime) = casework_authored_runtime(project)? {
                for key in ["taskAuthority", "destinations", "contextProviders"] {
                    if let Some(block) = runtime.get(key) {
                        config[key] = block.clone();
                    }
                }
                if runtime.get("taskAuthority").is_some() {
                    config["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
                        json!(clients);
                }
            }
            // The run binds this destination to the Coordinator's completion
            // endpoint, so the facts runtime declares it as the run will.
            if let Some(destination) = completion_destination {
                config["destinations"]["hooks"][destination] = json!({
                    "url": format!("http://127.0.0.1:1{}", super::bindings::REVIEW_COMPLETIONS_PATH),
                    "hmacSha256KeyRef": "secret:file/coordinator-completion-key",
                });
            }
            config["audit"]
                .as_object_mut()
                .expect("audit mapping")
                .remove("destination");
        }
        Product::Messaging => {
            config["retention"] = json!({"payloadRetentionDays": 7, "recordRetentionDays": 90, "receiptRetentionDays": 7});
        }
        Product::Documents => {
            config["audit"]
                .as_object_mut()
                .expect("audit mapping")
                .remove("destination");
            config["storage"] = json!({"type": "database"});
            config["contentVerification"] = json!({"type": "disabled"});
            config["cleanup"] = json!({"erasure": "active"});
        }
        Product::Scheduling => {
            config["audit"]
                .as_object_mut()
                .expect("audit mapping")
                .remove("destination");
            config["taskGrantStatus"] = json!("unchecked-final-fifteen-minutes");
            config["retention"] = json!({});
        }
        Product::Adapter => {
            let template = read_project_document(&project.join("runtime.example.yaml"))?;
            let mut endpoints = template["endpoints"]
                .as_array()
                .context("Adapter development endpoints must be a list")?
                .clone();
            for endpoint in &mut endpoints {
                if endpoint["credential"]["type"] == "basic" {
                    endpoint["credential"] = json!({"type": "basic", "usernameRef": "secret:file/upstream-user", "passwordRef": "secret:file/upstream-password"});
                }
            }
            return Ok(json!({
                "apiVersion": version, "kind": kind, "id": "dev-facts", "endpoints": endpoints,
                "allowedPrivateCidrs": ["10.0.0.1/32"], "listener": {"bind": "127.0.0.1:1"},
                "database": database, "secretProviders": secret_providers, "oidc": issuer_set(oidc),
                "audit": {"retentionDays": 1}, "idempotency": {"responseRetentionSeconds": 3600},
                "cursorKeyRef": "secret:file/cursor-key",
            }));
        }
        Product::Coordinator => {
            let authored = read_project_document(&project.join("runtime.yaml"))?;
            let profiles = coordinator_access_profiles(&authored)?;
            let mut access = issuer_set(oidc);
            access["accessProfiles"] = profiles.clone();
            return Ok(json!({
                "apiVersion": version, "kind": kind, "secretProviders": secret_providers, "database": database,
                "namespace": "coordinator_dev_facts", "connections": authored["connections"],
                "deployment": {
                    "databaseId": "dev-facts", "runtimeRole": "coordinator_runtime", "listener": listener,
                    "packages": [{"root": package, "expectedDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"}],
                    "authentication": access, "auditFile": scratch.join("audit.jsonl"), "auditKeyRef": "secret:file/audit-key",
                    "activeStateKey": 1, "stateKeys": {"1": {"keyRef": "secret:file/state-key"}},
                    "admissionKeyRef": "secret:file/admission-key"
                }
            }));
        }
        Product::Render => {
            return Ok(json!({
                "apiVersion": version, "kind": kind, "listener": {"bind": "127.0.0.1:1"},
                "package": {"root": package}, "secretProviders": secret_providers,
                "authentication": authentication, "audit": {"path": scratch.join("audit.jsonl")},
            }));
        }
        _ => unreachable!("product writes facts without a temporary runtime"),
    }
    Ok(config)
}

fn read_project_document(path: &Path) -> Result<Value> {
    let bytes = plan::read(path, MAXIMUM_DOCUMENT_BYTES as u64 + 1)?;
    Reader::new(path.display().to_string())
        .scan(&bytes)?
        .map(|node| node.to_json_value())
        .context("project document is empty")
}

/// A composed issuer fixture may use Casework's runtime-owned task authority.
pub(super) fn casework_task_authority(project: &Path) -> Result<Option<Value>> {
    Ok(casework_authored_runtime(project)?
        .and_then(|runtime| runtime.get("taskAuthority").cloned()))
}

fn casework_authored_runtime(project: &Path) -> Result<Option<Value>> {
    let path = project.join("runtime.yaml");
    if !path.try_exists()? {
        return Ok(None);
    }
    read_project_document(&path).map(Some)
}

fn coordinator_access_profiles(runtime: &Value) -> Result<&Value> {
    runtime.pointer("/deployment/authentication/accessProfiles")
        .filter(|profiles| profiles.as_object().is_some_and(|profiles| !profiles.is_empty()))
        .context("Coordinator development needs access profiles in runtime.yaml at deployment.authentication.accessProfiles")
}

/// Check the subject binding facts cannot represent before starting a run.
pub(super) fn validate_holders(root: &Path, plan: &Plan) -> Result<()> {
    for (index, product) in plan.products.iter().enumerate() {
        if product.product == Product::Coordinator {
            let runtime = read_project_document(&root.join(&product.project).join("runtime.yaml"))?;
            coordinator_profiles_for_run(&runtime, plan).map_err(|error| {
                plan::SemanticRefusal::new(
                    format!("/products/{index}/project"),
                    error.to_string(),
                    "Check the Coordinator runtime access profiles against the development holders and their product roles.",
                )
            })?;
        }
    }
    Ok(())
}

/// Use the same authored Coordinator permissions in the run that produced its
/// facts. Limit the configured OAuth client/subject pairs to the run's holders.
pub(super) fn coordinator_profiles_for_run(runtime: &Value, plan: &Plan) -> Result<Value> {
    let authored = coordinator_access_profiles(runtime)?;
    let mut profiles = serde_json::Map::<String, Value>::new();
    for person in plan.people.values() {
        let Some(grant) = person.grants.get(&Product::Coordinator) else {
            continue;
        };
        let profile = authored
            .get(&grant.profile)
            .context("Coordinator runtime no longer declares a role profile")?;
        let strings = |name| -> Result<BTreeSet<String>> {
            profile[name]
                .as_array()
                .context("Coordinator runtime profile has an invalid admission field")?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .context("Coordinator runtime profile has an invalid admission value")
                })
                .collect()
        };
        ensure!(
            strings("requesterClients")?.contains(&person.client)
                && strings("subjects")?.contains(&person.subject)
                && strings("requiredScopes")? == grant.scopes.iter().cloned().collect(),
            "a captured Coordinator role no longer agrees with its runtime profile"
        );
        let selected = profiles.entry(grant.profile.clone()).or_insert_with(|| {
            let mut selected = profile.clone();
            selected["requesterClients"] = json!([person.client]);
            selected["subjects"] = json!([]);
            selected
        });
        ensure!(
            selected["requesterClients"] == json!([person.client]),
            "a Coordinator profile names more than one development client"
        );
        let subjects = selected["subjects"]
            .as_array_mut()
            .expect("subjects inserted above");
        let subject = json!(person.subject);
        if !subjects.contains(&subject) {
            subjects.push(subject);
        }
    }
    Ok(Value::Object(profiles))
}

fn principals(report: &Value) -> Result<BTreeMap<String, String>> {
    let mut principals = BTreeMap::new();
    for profile in report["accessProfiles"]
        .as_array()
        .context("Casework explain did not report access profiles")?
    {
        let id = profile["id"]
            .as_str()
            .context("an explained Casework profile has no ID")?;
        let principal = profile["principalClaim"]
            .as_str()
            .context("an explained Casework profile has no principal claim")?;
        ensure!(
            principals
                .insert(id.to_owned(), principal.to_owned())
                .is_none(),
            "Casework explain repeated an access profile"
        );
    }
    Ok(principals)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BregProfile {
    #[serde(alias = "profileId")]
    id: String,
    #[serde(default)]
    requester_clients: BTreeSet<String>,
    required_scopes: BTreeSet<String>,
    #[serde(default)]
    required_purposes: BTreeSet<String>,
    actor_kind: Option<ActorKind>,
    principal_claim: Option<String>,
}

/// BReg's hosted writer deliberately excludes profiles that need no OAuth
/// scope. Its compiled access explanation states those exact empty sets,
/// including the equivalent record, dataset, action and Proposal decisions.
fn breg_explanation(explanation: &Value, issuer: &str, audience: &str) -> Result<DevFacts> {
    let entries = |pointer: &str| {
        explanation
            .pointer(pointer)
            .and_then(Value::as_array)
            .with_context(|| format!("BReg explain did not report {pointer}"))
    };
    let records = entries("/recordTypes")?
        .iter()
        .flat_map(|record| record["profiles"].as_array().into_iter().flatten());
    let datasets = entries("/statisticalDatasets")?
        .iter()
        .flat_map(|dataset| dataset["accessProfiles"].as_array().into_iter().flatten());
    let actions = entries("/actions/actions")?.iter();
    let policies = actions.flat_map(|action| {
        action["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(
                action["execution"]["proposal"]["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten(),
            )
    });
    let mut facts = IdentityFacts::new("breg", issuer, audience, Admission::Unrestricted);
    let direct = explanation
        .pointer("/claimContract/directClaims")
        .and_then(Value::as_object)
        .context("BReg explain did not report direct claim types")?;
    let mut claim_uses = BTreeMap::<&str, BTreeSet<String>>::new();
    for (name, direct_claim) in direct {
        let multi = direct_claim["multiValue"]
            .as_bool()
            .context("a BReg direct claim has no shape")?;
        facts.claims.insert(
            name.clone(),
            if multi {
                ClaimType::StringArray
            } else {
                ClaimType::String
            },
        );
        for usage in direct_claim["uses"]
            .as_array()
            .context("a BReg direct claim has no uses")?
        {
            if let Some(id) = usage["profileId"].as_str() {
                claim_uses.entry(id).or_default().insert(name.clone());
            }
        }
    }
    let mut profiles = BTreeMap::<String, AccessProfile>::new();
    let mut principal_claims = BTreeMap::<String, String>::new();
    for profile in records.chain(datasets).chain(policies) {
        let profile: BregProfile = serde_json::from_value(profile.clone())
            .map_err(|_| anyhow!("the BReg access explanation contains an incompatible profile"))?;
        let Some(principal) = profile.principal_claim else {
            continue;
        };
        if profile.actor_kind == Some(ActorKind::Agent) {
            // An agent profile requires delegated authority, which a direct
            // local test issuer cannot fabricate.
            continue;
        }
        let mut required_claims = claim_uses
            .get(profile.id.as_str())
            .cloned()
            .unwrap_or_default();
        if principal != "sub" {
            facts.claims.insert(principal.clone(), ClaimType::String);
            required_claims.insert(principal.clone());
        }
        let stated = AccessProfile {
            id: profile.id.clone(),
            scopes: profile.required_scopes.into_iter().collect(),
            purposes: profile.required_purposes.into_iter().collect(),
            requester_clients: (!profile.requester_clients.is_empty())
                .then(|| profile.requester_clients.into_iter().collect()),
            actor_kind: profile.actor_kind,
            required_claims: required_claims.into_iter().collect(),
            exchange: None,
            selected_by: BTreeMap::new(),
            admitted_actor_kinds: Vec::new(),
            refused_claims: Vec::new(),
        };
        if let Some(existing) = profiles.get(&profile.id) {
            ensure!(
                existing == &stated && principal_claims[&profile.id] == principal,
                "the BReg profile has different direct token requirements on different surfaces"
            );
        }
        principal_claims.insert(profile.id.clone(), principal);
        profiles.insert(profile.id, stated);
    }
    facts.access_profiles = profiles.into_values().collect();
    if facts
        .access_profiles
        .iter()
        .any(|profile| !profile.purposes.is_empty())
    {
        facts
            .claims
            .insert("registry_purpose".to_owned(), ClaimType::String);
    }
    Ok(DevFacts {
        facts,
        principal_claims,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breg_facts_keep_exact_empty_scopes_and_claim_types() {
        let explanation = json!({
            "claimContract": {
                "principalClaims": ["registry_principal"],
                "directClaims": {"districts": {"multiValue": true, "uses": [{"profileId": "reader"}]}}
            },
            "recordTypes": [{"profiles": [{"id": "reader", "requiredScopes": [],
                "requiredPurposes": ["review"], "principalClaim": "registry_principal", "requesterClients": ["worker"]}]}],
            "statisticalDatasets": [], "actions": {"actions": []}
        });
        let facts =
            breg_explanation(&explanation, "https://issuer.example.test", "urn:breg").unwrap();
        assert_eq!(facts.principal_claims["reader"], "registry_principal");
        assert_eq!(facts.facts.claims["districts"], ClaimType::StringArray);
        assert_eq!(
            facts.facts.access_profiles[0].required_claims,
            ["districts", "registry_principal"]
        );
        assert!(facts.facts.access_profiles[0].scopes.is_empty());
        assert_eq!(facts.facts.access_profiles[0].purposes, ["review"]);
        assert_eq!(
            facts.facts.access_profiles[0].requester_clients.as_deref(),
            Some(&["worker".to_owned()][..])
        );
    }

    #[test]
    fn inconsistent_breg_variants_cannot_expand_a_profile() {
        let explanation = json!({
            "claimContract": {"principalClaims": ["sub"], "directClaims": {}},
            "recordTypes": [{"profiles": [{"id": "reader", "requiredScopes": ["read"], "principalClaim": "sub"}]}],
            "statisticalDatasets": [],
            "actions": {"actions": [{"permissions": [{"profileId": "reader", "requiredScopes": ["write"], "principalClaim": "sub"}], "execution": {"mode": "immediate"}}]}
        });
        assert!(breg_explanation(&explanation, "https://issuer.example.test", "urn:breg").is_err());
    }

    #[test]
    fn coordinator_projection_validates_subjects_without_enlarging_profile_admission() {
        let runtime = json!({"deployment": {"authentication": {"accessProfiles": {
            "reader": {"requesterClients": ["worker", "other-client"], "subjects": ["fixture-user", "another-user"],
                "requiredScopes": ["read"], "workflows": ["fixture"], "actions": ["status"]},
            "other": {"requesterClients": ["other-client"], "subjects": ["other-user"],
                "requiredScopes": ["write"], "workflows": ["fixture"], "actions": ["start"]},
        }}}});
        let mut plan: Plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.test",
            "products": [{"product":"coordinator","project":".","audience":"urn:coordinator"}],
            "people": {"worker":{"subject":"fixture-user","client":"worker","grants":{"coordinator":{"profile":"reader","scopes":["read"]}}}},
            "journeyFile": "dev-journeys.yaml",
        })).unwrap();
        assert_eq!(
            coordinator_profiles_for_run(&runtime, &plan).unwrap(),
            json!({
                "reader": {"requesterClients": ["worker"], "subjects": ["fixture-user"],
                    "requiredScopes": ["read"], "workflows": ["fixture"], "actions": ["status"]},
            })
        );
        plan.people.get_mut("worker").unwrap().subject = "unlisted".to_owned();
        assert!(coordinator_profiles_for_run(&runtime, &plan).is_err());
    }

    #[test]
    fn casework_facts_configure_the_bound_completion_destination() {
        let root = tempfile::tempdir().unwrap();
        let plan: ProductPlan = serde_json::from_value(json!({
            "product": "casework", "project": ".", "audience": "urn:casework",
        }))
        .unwrap();
        for destination in [None, Some("coordinator-wake")] {
            let config = runtime_for_facts(
                &plan,
                root.path(),
                root.path(),
                &root.path().join("package"),
                "https://issuer.example.test",
                &BTreeSet::new(),
                destination,
            )
            .unwrap();
            let hooks = &config["destinations"]["hooks"];
            match destination {
                None => assert!(config.get("destinations").is_none(), "{config}"),
                Some(id) => {
                    assert_eq!(hooks.as_object().unwrap().len(), 1, "{config}");
                    assert!(hooks[id]["url"]
                        .as_str()
                        .unwrap()
                        .ends_with(super::super::bindings::REVIEW_COMPLETIONS_PATH));
                    assert!(hooks[id]["hmacSha256KeyRef"]
                        .as_str()
                        .unwrap()
                        .starts_with("secret:file/"));
                }
            }
        }
    }

    #[test]
    fn evidence_facts_projection_uses_the_run_issuer_and_matching_claim_names() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            project.join("authority.yaml"),
            b"fixture
",
        )
        .unwrap();
        std::fs::write(project.join("local-target.yaml"), serde_json::to_vec(&json!({
            "authority": "authority.yaml",
            "authentication": {"oidc": {
                "issuers": {"main": {"issuer": "https://issuer.example.test", "audience": "urn:original"}},
                "principalClaim": "custom_principal", "requesterTagsClaim": "custom_tags",
                "evidenceAudienceClaim": "custom_audience",
            }},
        })).unwrap()).unwrap();
        for external in [None, Some("https://external.example.test/jwks")] {
            let scratch = tempfile::tempdir().unwrap();
            let path = evidence_target(
                &project,
                scratch.path(),
                "https://effective.example.test",
                external,
                "urn:effective",
            )
            .unwrap();
            let target = read_project_document(&path).unwrap();
            let oidc = &target["authentication"]["oidc"];
            assert_eq!(
                oidc["issuers"]["main"]["issuer"],
                "https://effective.example.test"
            );
            assert_eq!(oidc["issuers"]["main"]["audience"], "urn:effective");
            let expected = if external.is_some() {
                ["custom_principal", "custom_tags", "custom_audience"]
            } else {
                ["sub", "evidence_tags", "evidence_audience"]
            };
            for (key, expected) in [
                "principalClaim",
                "requesterTagsClaim",
                "evidenceAudienceClaim",
            ]
            .into_iter()
            .zip(expected)
            {
                assert_eq!(oidc[key], expected);
            }
            assert_eq!(
                std::fs::read(scratch.path().join("evidence-authority.yaml")).unwrap(),
                b"fixture
"
            );
        }
    }
}
