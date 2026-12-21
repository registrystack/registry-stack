// SPDX-License-Identifier: Apache-2.0
//! Project-owned identity facts used when resolving development roles.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context, Result};
use registry_platform_config::identity_facts::{
    self, AccessProfile, ActorKind, Admission, ClaimType, IdentityFacts,
};
use registry_platform_config::package::{verify_package, PackageLimits};
use registry_platform_yaml::{Reader, MAXIMUM_DOCUMENT_BYTES};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    bindings::{self, Bindings},
    generated_yaml,
    plan::{self, Plan, Product, ProductPlan},
    product_tool,
    products::{
        child_command, inspection_failed, issuer_set, strict_tool_report, tool_report,
        wait_for_tool,
    },
    signals, write_private,
};

pub(super) struct DevFacts {
    pub facts: IdentityFacts,
    /// The access explanation already read to resolve BReg roles.
    pub breg_access: Option<Value>,
    /// A named claim derived from the synthetic subject by the product's issuer path.
    pub principal_claims: BTreeMap<String, String>,
}

/// The isolated Scheduling availability profile that the developer tool
/// configures in both its offline facts runtime and the serving runtime.
pub(super) const SCHEDULING_AVAILABILITY_SCOPE: &str = "scheduling:public-availability";

/// Query validated product contracts offline. The temporary runtime
/// configurations supply only the issuer context and mock paths needed by the
/// owning tools, which read no database, endpoint, or secret.
pub(super) fn load(
    root: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    products: &[ProductPlan],
    clients: &BTreeSet<String>,
    bindings: &Bindings,
    offline_check: bool,
) -> Result<BTreeMap<String, DevFacts>> {
    let scratch = tempfile::tempdir()?;
    let scratch_root = scratch.path().canonicalize()?;
    let terminate = signals()?;
    let issuer = if issuer == "run" {
        "https://identity.dev-facts.example.test"
    } else {
        issuer
    };
    let completion_destination = bindings
        .coordinator_review_producer
        .as_ref()
        .map(|binding| binding.completion_destination.as_str());
    let evidence_source = bindings.evidence_source.as_ref().and_then(|_| {
        products
            .iter()
            .find(|entry| entry.product == Product::Breg)
            .map(|entry| (bindings, entry.audience.as_str()))
    });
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
            let facts_dir = if plan.id.is_some() {
                let directory = scratch_root.join(plan.resource_name());
                std::fs::create_dir(&directory)?;
                directory
            } else {
                scratch_root.clone()
            };
            load_product_facts(
                &tool,
                plan,
                &project,
                &facts_dir,
                issuer,
                external_jwks_uri,
                clients,
                completion_destination,
                evidence_source,
                &terminate,
                offline_check,
            )
        })();
        let result = facts_result.map_err(|error: anyhow::Error| {
            if error.is::<plan::SemanticRefusal>() {
                return error;
            }
            if error.is::<InvalidBregSubject>() {
                return plan::SemanticRefusal::new(
                    &field,
                    error.to_string(),
                    "Bind sub to a string-valued field with a scalar row predicate in the BReg project.",
                ).into();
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
            facts.insert(plan.key().to_owned(), result).is_none(),
            "a development project is listed more than once"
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
    evidence_source: Option<(&Bindings, &str)>,
    terminate: &AtomicBool,
    offline_check: bool,
) -> Result<DevFacts> {
    let product = plan.product;
    if product == Product::Breg {
        let report = checked_report(
            tool,
            product,
            "explain",
            &[OsStr::new("access"), project.as_os_str()],
            terminate,
            offline_check,
        )?;
        let mut facts = breg_explanation(&report["explanation"], issuer, &plan.audience)?;
        facts.breg_access = Some(report);
        return Ok(facts);
    }
    let file = scratch.join(format!("{}-identity-facts.yaml", product.name()));
    let report = native_facts(
        tool,
        plan,
        project,
        scratch,
        issuer,
        external_jwks_uri,
        clients,
        completion_destination,
        evidence_source,
        &file,
        terminate,
        offline_check,
    )?;
    let bytes = if offline_check {
        read_offline_facts(&file)?
    } else {
        plan::read(&file, MAXIMUM_DOCUMENT_BYTES as u64)?
    };
    let facts = identity_facts::read(&file.to_string_lossy(), &bytes)?;
    validate_facts_context(&facts, product, issuer, &plan.audience)?;
    if let Some(report) = report {
        validate_written_facts(product, &report, &file, &facts)?;
    }
    let principal_claims = if product == Product::Casework {
        let report = checked_report(
            tool,
            product,
            "explain",
            &[project.as_os_str()],
            terminate,
            offline_check,
        )?;
        principals(&report)?
    } else {
        BTreeMap::new()
    };
    Ok(DevFacts {
        breg_access: None,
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
    offline_check: bool,
) -> Result<Value> {
    let read = if offline_check {
        strict_tool_report
    } else {
        tool_report
    };
    let (status, report) = read(tool, product.name(), command, args, terminate)?;
    if offline_check && (status.success() || status.code() == Some(1)) {
        validate_offline_report(&report, product, command, status.success())?;
    }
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
    evidence_source: Option<(&Bindings, &str)>,
    output: &Path,
    terminate: &AtomicBool,
    offline_check: bool,
) -> Result<Option<Value>> {
    let product = plan.product;
    let package = scratch.join(format!("{}-package", product.name()));
    let messaging_tool = (offline_check && product == Product::Messaging)
        .then(|| tool_digest(tool))
        .transpose()?;
    let package_report = if matches!(product, Product::Messaging | Product::Scheduling) {
        let report = checked_report(
            tool,
            product,
            "package",
            &[
                project.as_os_str(),
                OsStr::new("--output"),
                package.as_os_str(),
            ],
            terminate,
            offline_check,
        )?;
        if offline_check {
            ensure!(
                package
                    .to_str()
                    .is_some_and(|path| report["output"] == path)
                    && report["dryRun"] == false,
                "the owning tool reported a different package output"
            );
        }
        Some(report)
    } else {
        None
    };
    let runtime = scratch.join(format!("{}-runtime.yaml", product.name()));
    let (config_file, messaging_pins) = if product == Product::Evidence {
        (
            evidence_target(
                project,
                scratch,
                issuer,
                external_jwks_uri,
                &plan.audience,
                |target| {
                    if let Some((bindings, resource)) = evidence_source {
                        // Identity facts precede role resolution. Scope here only
                        // supplies the shape for offline target validation.
                        bindings::render_evidence_for_check(
                            bindings,
                            issuer,
                            resource,
                            "registry:evidence:lookup",
                            target,
                        )?;
                    }
                    Ok(())
                },
            )?,
            None,
        )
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
        let bytes = generated_yaml(&config)?;
        write_private(&runtime, &bytes)?;
        let pins = if let Some(tool) = messaging_tool {
            let digest = package_report
                .as_ref()
                .and_then(|report| report["projectDigest"].as_str())
                .context("missing Messaging package digest")?;
            Some(MessagingPins {
                tool,
                runtime: Sha256::digest(&bytes).into(),
                package: digest.to_owned(),
            })
        } else {
            None
        };
        (runtime, pins)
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
        return Ok(None);
    }
    if let Some(pins) = &messaging_pins {
        pins.check(tool, &package, &config_file)?;
    }
    let report = checked_report(tool, product, "generate", &args, terminate, offline_check);
    if let Some(pins) = &messaging_pins {
        pins.check(tool, &package, &config_file)?;
    }
    Ok(offline_check.then_some(report?))
}

fn validate_facts_context(
    facts: &IdentityFacts,
    product: Product,
    issuer: &str,
    audience: &str,
) -> Result<()> {
    ensure!(
        facts.product == product.name(),
        "the owning tool wrote facts for a different product"
    );
    ensure!(
        facts.issuer == issuer && facts.audience == audience,
        "the owning tool wrote facts for a different issuer or audience"
    );
    Ok(())
}

fn validate_offline_report(
    report: &Value,
    product: Product,
    command: &str,
    success: bool,
) -> Result<()> {
    let (kind, format) = match product {
        Product::Adapter => ("AdapterCtlReport", "adapter/ctl-report/v1alpha1"),
        Product::Breg => ("BRegCtlReport", "breg/ctl-report/v1alpha1"),
        Product::Casework => ("CaseworkReport", "casework/report/v1"),
        Product::Coordinator => ("CoordinatorCtlReport", "coordinator/ctl-report/v1alpha1"),
        Product::Documents => ("DocumentsCtlReport", "documents/ctl-report/v1alpha1"),
        Product::Evidence => ("EvidenceCtlReport", "evidence/ctl-report/v1alpha1"),
        Product::Messaging => ("MessagingCtlReport", "messaging/ctl-report/v1alpha1"),
        Product::Scheduling => ("SchedulingCtlReport", "scheduling/ctl-report/v1alpha1"),
        Product::Discovery | Product::Render => {
            anyhow::bail!(
                "{} has no JSON owner identity facts receipt",
                product.name()
            )
        }
    };
    let status = if success {
        "complete"
    } else {
        "domain-refusal"
    };
    let command = match (product, command) {
        (Product::Casework, "generate") => "generate-identity-facts",
        (_, "generate") => "generate identity-facts",
        (_, other) => other,
    };
    let version = format!("id.registrystack.org/formats/{format}");
    ensure!(
        report["kind"] == kind
            && report["apiVersion"] == version
            && report["command"] == command
            && report["status"] == status
            && report["ok"] == success,
        "the owning tool did not return the expected offline report"
    );
    Ok(())
}

fn validate_written_facts(
    product: Product,
    report: &Value,
    output: &Path,
    facts: &IdentityFacts,
) -> Result<()> {
    ensure!(
        output.to_str().is_some_and(|path| report["output"] == path),
        "the owning tool reported a different identity facts output"
    );
    // Coordinator's receipt names the output. The shared typed file carries
    // the actual inventory, as it does for the other writers.
    if product != Product::Coordinator {
        ensure!(
            report["accessProfiles"].as_u64() == Some(facts.access_profiles.len() as u64)
                && report["claims"].as_u64() == Some(facts.claims.len() as u64),
            "the owning tool report does not match the written identity facts inventory"
        );
    }
    if matches!(product, Product::Casework | Product::Evidence) {
        ensure!(
            report["product"] == product.name()
                && report["assertionIssuers"].as_u64()
                    == Some(facts.assertion_issuers.len() as u64),
            "the owning tool report does not match the written assertion issuer inventory"
        );
    }
    Ok(())
}

// Messaging derives admitted clients from the package built for this inspection.
struct MessagingPins {
    tool: [u8; 32],
    runtime: [u8; 32],
    package: String,
}

impl MessagingPins {
    fn check(&self, tool: &Path, package: &Path, runtime: &Path) -> Result<()> {
        ensure!(
            tool_digest(tool)? == self.tool,
            "the Messaging owner tool changed"
        );
        ensure!(
            runtime_digest(runtime)? == self.runtime,
            "the Messaging runtime input changed"
        );
        let verified =
            verify_package(package, &PackageLimits::default(), "messagingctl package")
                .map_err(|_| anyhow!("the Messaging package changed or could not be verified"))?;
        ensure!(
            verified.digest() == self.package,
            "the Messaging package changed"
        );
        Ok(())
    }
}

fn open_offline_file(path: &Path) -> Result<File> {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "the offline inspection input is not a regular file"
    );
    Ok(file)
}

fn read_offline_facts(path: &Path) -> Result<Vec<u8>> {
    let limit = MAXIMUM_DOCUMENT_BYTES as u64;
    let mut bytes = Vec::new();
    open_offline_file(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "the offline identity facts exceed their read bound"
    );
    Ok(bytes)
}

fn file_digest(path: &Path, limit: u64) -> Result<[u8; 32]> {
    let mut file = open_offline_file(path)?.take(limit + 1);
    let mut hasher = Sha256::new();
    let mut buffer = [0; 8192];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    ensure!(
        file.limit() > 0,
        "the offline inspection input exceeds its read bound"
    );
    Ok(hasher.finalize().into())
}

fn tool_digest(tool: &Path) -> Result<[u8; 32]> {
    // Includes debug tools while bounding read time and memory for this offline check.
    const MAX_TOOL_BYTES: u64 = 512 * 1024 * 1024;
    file_digest(tool, MAX_TOOL_BYTES).context("cannot read the Messaging owner tool")
}

fn runtime_digest(runtime: &Path) -> Result<[u8; 32]> {
    file_digest(runtime, MAXIMUM_DOCUMENT_BYTES as u64)
        .context("cannot read the Messaging runtime input")
}

pub(super) fn check_evidence_source(
    tool: &Path,
    project: &Path,
    plan: &Plan,
    binding: &bindings::EvidenceSource,
    terminate: &AtomicBool,
) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    let issuer = bindings::issuer_for_check(plan);
    let grant = &plan.people[&binding.identity].grants[&Product::Breg];
    let path = evidence_target(
        project,
        scratch.path(),
        issuer,
        None,
        &plan.product(Product::Evidence).audience,
        |target| {
            bindings::render_evidence_for_check(
                &plan.bindings,
                issuer,
                &plan.product(Product::Breg).audience,
                &grant.scopes.join(" "),
                target,
            )
        },
    )?;
    checked_report(
        tool,
        Product::Evidence,
        "check",
        &[
            project.as_os_str(),
            OsStr::new("--target"),
            path.as_os_str(),
            OsStr::new("--posture"),
            OsStr::new("development"),
        ],
        terminate,
        true,
    )
    .map_err(|error| {
        if let Some(refused) = error.downcast_ref::<NativeRefusal>() {
            return plan::SemanticRefusal::new(
                "/bindings/evidenceSource/connection",
                format!(
                    "Evidence refused the rendered development target ({}).",
                    refused.codes
                ),
                "Check the Evidence project and the connection in local-target.yaml.",
            )
            .into();
        }
        error
    })?;
    Ok(())
}

pub(super) fn evidence_target(
    project: &Path,
    scratch: &Path,
    issuer: &str,
    external_jwks_uri: Option<&str>,
    audience: &str,
    render_source: impl FnOnce(&mut Value) -> Result<()>,
) -> Result<std::path::PathBuf> {
    let source = plan::resolve_file_inside(
        project,
        Path::new("local-target.yaml"),
        "/products",
        "Evidence local target (local-target.yaml)",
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
    render_source(&mut target)?;
    let path = scratch.join("evidence-target.yaml");
    write_private(&path, &generated_yaml(&target)?)?;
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
    let version = product.runtime_api_version();
    let secret_providers = json!({"file": {"root": scratch}});
    let database = json!({"runtimeUrlRef": "secret:file/runtime-url", "migrationUrlRef": "secret:file/migration-url"});
    let listener = json!({"bind": "127.0.0.1:1", "tlsTermination": "loopback-plaintext"});
    let audit = json!({"destination": "file", "path": scratch.join("audit.jsonl"), "retentionDays": 90, "hashKeyRef": "secret:file/audit-key", "hashKeyCustody": "development-generated"});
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
            config["authentication"]["oidc"]["availabilityScope"] =
                json!(SCHEDULING_AVAILABILITY_SCOPE);
            config["audit"]
                .as_object_mut()
                .expect("audit mapping")
                .remove("destination");
            config["taskGrantStatus"] = json!("unchecked-final-fifteen-minutes");
            config["retention"] = json!({});
            // The run binds each URL observer to its signed hook sink, so the
            // facts runtime declares the same destinations as the run will.
            for id in super::products::signed_hook_destinations(product, project)? {
                let reference = format!("secret:file/{}-hook-{id}", product.name());
                config["destinations"]["hooks"][id.as_str()] =
                    super::products::signed_hook_destination("http://127.0.0.1:1", &id, &reference);
            }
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
                "audit": audit, "idempotency": {"responseRetentionSeconds": 3600},
                "cursorKeyRef": "secret:file/cursor-key",
            }));
        }
        Product::Coordinator => {
            let authored = read_project_document(&project.join("runtime.yaml"))?;
            let profiles = coordinator_access_profiles(&authored)?;
            let mut access = issuer_set(oidc);
            access["accessProfiles"] = profiles.clone();
            let dep_operators = authored
                .pointer("/deployment/operatorProfiles")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let dep_recovery = authored
                .pointer("/deployment/recoveryProfiles")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let mut workflows = serde_json::Map::new();
            let placeholder_pkg = json!({
                "root": package,
                "expectedDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            });
            if let Some(authored_workflows) = authored
                .pointer("/deployment/workflows")
                .and_then(Value::as_object)
            {
                for (id, entry) in authored_workflows {
                    let mut workflow = entry.clone();
                    workflow["package"] = placeholder_pkg.clone();
                    workflows.insert(id.clone(), workflow);
                }
            } else {
                let mut starting = Vec::new();
                let mut operators = Vec::new();
                if let Some(map) = profiles.as_object() {
                    for (id, profile) in map {
                        if profile.get("actsAs").and_then(Value::as_str) == Some("operator") {
                            operators.push(json!(id));
                        } else {
                            starting.push(json!(id));
                        }
                    }
                }
                workflows.insert(
                    "dev-facts".to_owned(),
                    json!({
                        "package": placeholder_pkg,
                        "startingProfiles": starting,
                        "operatorProfiles": operators,
                        "recoveryProfiles": operators,
                    }),
                );
            }
            return Ok(json!({
                "apiVersion": version, "kind": kind, "secretProviders": secret_providers, "database": database,
                "namespace": "coordinator_dev_facts", "connections": authored["connections"],
                "deployment": {
                    "databaseId": "dev-facts", "runtimeRole": "coordinator_runtime", "listener": listener,
                    "operatorProfiles": dep_operators,
                    "recoveryProfiles": dep_recovery,
                    "workflows": workflows,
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
                "authentication": authentication, "audit": {"path": scratch.join("audit.jsonl"), "retentionDays": 90},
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
            coordinator_project_profiles(&runtime, plan, product).map_err(|error| {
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
#[cfg(test)]
pub(super) fn coordinator_profiles_for_run(runtime: &Value, plan: &Plan) -> Result<Value> {
    coordinator_project_profiles(runtime, plan, plan.product(Product::Coordinator))
}

pub(super) fn coordinator_project_profiles(
    runtime: &Value,
    plan: &Plan,
    project: &ProductPlan,
) -> Result<Value> {
    let authored = coordinator_access_profiles(runtime)?;
    let mut profiles = serde_json::Map::<String, Value>::new();
    for person in plan
        .people
        .values()
        .chain(plan.function_identities.values())
    {
        let Some(grant) = person.grant_for(project) else {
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

#[derive(Debug, thiserror::Error)]
#[error("The BReg sub row boundary must accept a scalar subject string.")]
struct InvalidBregSubject;

/// BReg's hosted writer deliberately excludes profiles that need no OAuth
/// scope. Its compiled access explanation states those exact empty sets,
/// including record, dataset, action, Proposal and mandate check decisions.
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
    let mandate_checks = explanation["mandateChecks"]
        .as_array()
        .into_iter()
        .flatten();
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
        let uses = direct_claim["uses"]
            .as_array()
            .context("a BReg direct claim has no uses")?;
        if name == "sub" {
            // Every issued token already carries this subject. The owning
            // explanation must describe a scalar field that reads a JSON string.
            if multi
                || !matches!(
                    direct_claim["fieldType"]["type"].as_str(),
                    Some(
                        "string"
                            | "text"
                            | "decimal"
                            | "date"
                            | "timestamp"
                            | "uuid"
                            | "reference"
                            | "vocabulary-code"
                    )
                )
            {
                return Err(InvalidBregSubject.into());
            }
            continue;
        }
        facts.claims.insert(
            name.clone(),
            if multi {
                ClaimType::StringArray
            } else {
                ClaimType::String
            },
        );
        for usage in uses {
            if let Some(id) = usage["profileId"].as_str() {
                claim_uses.entry(id).or_default().insert(name.clone());
            }
        }
    }
    let mut profiles = BTreeMap::<String, AccessProfile>::new();
    let mut principal_claims = BTreeMap::<String, String>::new();
    for profile in records
        .chain(datasets)
        .chain(policies)
        .chain(mandate_checks)
    {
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
        breg_access: None,
        facts,
        principal_claims,
    })
}

#[cfg(test)]
#[path = "dev_facts/offline_tests.rs"]
mod offline_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_owner_report_refuses_an_incomplete_or_outdated_report() {
        let complete = json!({
            "apiVersion": "id.registrystack.org/formats/casework/report/v1",
            "kind": "CaseworkReport", "command": "generate-identity-facts",
            "status": "complete", "ok": true, "product": "casework",
            "output": "/fixture/facts.yaml", "accessProfiles": 2, "claims": 3,
            "assertionIssuers": 0
        });
        validate_offline_report(&complete, Product::Casework, "generate", true).unwrap();
        let mut incomplete = complete.clone();
        incomplete.as_object_mut().unwrap().remove("ok");
        assert!(validate_offline_report(&incomplete, Product::Casework, "generate", true).is_err());
        for (field, wrong) in [
            (
                "apiVersion",
                json!("id.registrystack.org/formats/casework/report/v1alpha2"),
            ),
            ("kind", json!("OtherReport")),
            ("command", json!("explain")),
            ("status", json!("domain-refusal")),
            ("ok", json!(false)),
        ] {
            let mut outdated = complete.clone();
            outdated[field] = wrong;
            assert!(
                validate_offline_report(&outdated, Product::Casework, "generate", true).is_err(),
                "{field}"
            );
        }
        let mut refusal = complete;
        refusal["ok"] = json!(false);
        refusal["status"] = json!("domain-refusal");
        refusal["diagnostics"] = json!([{"code": "casework.identity.refused"}]);
        validate_offline_report(&refusal, Product::Casework, "generate", false).unwrap();
    }

    #[test]
    fn offline_report_requires_unique_members_from_owner_subprocess() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("offline-report");
        let body = r#"{"ok":false,"ok":true,"command":"explain","status":"complete",
             "kind":"BRegCtlReport","apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1"}"#;
        crate::write_executable_fixture(&tool, &format!("#!/bin/sh\nprintf '%s' '{body}'\n"))
            .unwrap();
        let terminate = AtomicBool::new(false);
        checked_report(&tool, Product::Breg, "explain", &[], &terminate, false).unwrap();
        let error =
            checked_report(&tool, Product::Breg, "explain", &[], &terminate, true).unwrap_err();
        assert_eq!(error.to_string(), "breg explain did not emit a JSON report");
    }

    #[test]
    fn offline_evidence_check_preserves_integers_and_validates_the_report() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("offline-report");
        let terminate = AtomicBool::new(false);
        let body = r#"{"ok":true,"command":"check","status":"complete",
            "kind":"EvidenceCtlReport","apiVersion":"id.registrystack.org/formats/evidence/ctl-report/v1alpha1",
            "sources":[{"facts":{"properties":{"sequence":{"maximum":9223372036854775807}}}}]}"#;
        let read = |body: &str| {
            crate::write_executable_fixture(&tool, &format!("#!/bin/sh\nprintf '%s' '{body}'\n"))
                .unwrap();
            checked_report(&tool, Product::Evidence, "check", &[], &terminate, true)
        };
        let report = read(body).unwrap();
        assert_eq!(
            report["sources"][0]["facts"]["properties"]["sequence"]["maximum"].as_i64(),
            Some(i64::MAX)
        );
        let duplicate = body.replace("9223372036854775807", "0,\"maximum\":1");
        assert_eq!(
            read(&duplicate).unwrap_err().to_string(),
            "evidence check did not emit a JSON report"
        );
        for (original, wrong) in [
            ("EvidenceCtlReport", "BRegCtlReport"),
            ("evidence/ctl-report", "breg/ctl-report"),
            ("\"check\"", "\"explain\""),
            ("\"complete\"", "\"domain-refusal\""),
            ("\"ok\":true", "\"ok\":false"),
        ] {
            assert_eq!(
                read(&body.replace(original, wrong))
                    .unwrap_err()
                    .to_string(),
                "the owning tool did not return the expected offline report"
            );
        }
    }

    #[test]
    fn offline_evidence_identity_report_keeps_the_strict_numeric_policy() {
        let scratch = tempfile::tempdir().unwrap();
        let tool = scratch.path().join("offline-report");
        let terminate = AtomicBool::new(false);
        let read = |count: &str| {
            let body = format!(
                r#"{{"ok":true,"command":"generate identity-facts","status":"complete",
                "kind":"EvidenceCtlReport","apiVersion":"id.registrystack.org/formats/evidence/ctl-report/v1alpha1",
                "product":"evidence","accessProfiles":{count},"claims":0,"assertionIssuers":0}}"#
            );
            crate::write_executable_fixture(&tool, &format!("#!/bin/sh\nprintf '%s' '{body}'\n"))
                .unwrap();
            checked_report(&tool, Product::Evidence, "generate", &[], &terminate, true)
        };
        assert_eq!(read("1").unwrap()["accessProfiles"], 1);
        assert_eq!(
            read("9223372036854775807").unwrap_err().to_string(),
            "evidence generate did not emit a JSON report"
        );
    }

    #[test]
    fn offline_owner_report_correlates_exact_output_and_facts() {
        let product = Product::Messaging;
        let output = Path::new("/fixture/facts.yaml");
        let facts = IdentityFacts::new(
            product.name(),
            "https://issuer.example.test",
            "urn:fixture:messages",
            Admission::Unrestricted,
        );
        let report = json!({"output": output, "accessProfiles": 0, "claims": 0});
        validate_written_facts(product, &report, output, &facts).unwrap();
        for (field, value) in [
            ("output", json!("/other/facts.yaml")),
            ("accessProfiles", json!(1)),
            ("claims", json!(1)),
        ] {
            let mut stale = report.clone();
            stale[field] = value;
            assert!(
                validate_written_facts(product, &stale, output, &facts).is_err(),
                "{field}"
            );
        }
        for (issuer, audience) in [
            ("https://outdated.example.test", facts.audience.as_str()),
            (facts.issuer.as_str(), "urn:outdated"),
        ] {
            assert!(validate_facts_context(&facts, product, issuer, audience).is_err());
        }
        validate_facts_context(&facts, product, &facts.issuer, &facts.audience).unwrap();
    }

    #[test]
    fn offline_messaging_pins_refuse_independent_changes() {
        use registry_platform_config::package::write_package;

        let scratch = tempfile::tempdir().unwrap();
        let package = scratch.path().join("package");
        let manifest = package.join("messaging.yaml");
        let tool = scratch.path().join("messagingctl");
        let runtime = scratch.path().join("runtime.yaml");
        let verified = write_package(
            &package,
            &BTreeMap::from([("messaging.yaml".to_owned(), b"package".to_vec())]),
            None,
            &PackageLimits::default(),
            "messagingctl package",
        )
        .unwrap();
        std::fs::write(&tool, b"owner tool").unwrap();
        std::fs::write(&runtime, b"runtime").unwrap();
        let pins = MessagingPins {
            tool: tool_digest(&tool).unwrap(),
            runtime: runtime_digest(&runtime).unwrap(),
            package: verified.digest().to_owned(),
        };
        pins.check(&tool, &package, &runtime).unwrap();
        for (path, expected) in [
            (&tool, "tool changed"),
            (&runtime, "runtime input changed"),
            (&manifest, "package changed"),
        ] {
            let original = std::fs::read(path).unwrap();
            std::fs::write(path, b"outdated").unwrap();
            assert!(pins
                .check(&tool, &package, &runtime)
                .unwrap_err()
                .to_string()
                .contains(expected));
            std::fs::write(path, original).unwrap();
        }
        pins.check(&tool, &package, &runtime).unwrap();
    }

    #[test]
    #[ignore = "requires the matched messagingctl via RSTACK_MESSAGINGCTL_BIN"]
    fn offline_messaging_native_facts_retain_actorless_owner_profile() {
        use identity_facts::ACTOR_KIND_CLAIM;

        let project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/messaging/examples/starter")
            .canonicalize()
            .unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let plan = ProductPlan {
            id: None,
            product: Product::Messaging,
            project: ".".into(),
            audience: "urn:example:messaging".into(),
        };
        let observed = load_product_facts(
            &product_tool(Product::Messaging).unwrap(),
            &plan,
            &project,
            &scratch.path().canonicalize().unwrap(),
            "https://issuer.example.test",
            None,
            &BTreeSet::new(),
            None,
            None,
            &AtomicBool::new(false),
            true,
        )
        .unwrap();
        let operation = observed
            .facts
            .access_profiles
            .iter()
            .find(|profile| profile.id == "operations")
            .unwrap();
        assert_eq!(operation.scopes, ["messaging:operate"]);
        assert!(operation.actor_kind.is_none());
        assert!(operation.admitted_actor_kinds.is_empty());
        assert!(!operation.selected_by.contains_key(ACTOR_KIND_CLAIM));
        assert!(!operation
            .required_claims
            .iter()
            .chain(&operation.refused_claims)
            .any(|claim| claim == ACTOR_KIND_CLAIM));
    }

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
    fn a_mandate_only_role_resolves_without_record_access() {
        // Mirror BReg's mandate_checks_retain_service_authority_without_record_access.
        let id = "document-store-mandates";
        let mut explanation = json!({
            "accessProfiles": [{"id": id}],
            "claimContract": {
                "principalClaims": ["service_id", "sub"],
                "requesterClients": ["documents-mandate-check"],
                "purposeRequired": true,
                "directClaims": {}
            },
            "recordTypes": [{"recordType": "guardianship", "profiles": []}],
            "statisticalDatasets": [], "actions": {"actions": []},
            "mandateChecks": [{
                "profileId": id,
                "resources": ["guardianship"],
                "actorKind": "service",
                "requesterClients": ["documents-mandate-check"],
                "principalClaim": "service_id",
                "requiredScopes": ["mandates:verify"],
                "requiredPurposes": ["delivery"]
            }]
        });
        let facts =
            breg_explanation(&explanation, "https://issuer.example.test", "urn:breg").unwrap();
        let [service] = facts.facts.access_profiles.as_slice() else {
            panic!("expected the mandate-only service profile");
        };
        assert_eq!(service.id, id);
        assert_eq!(
            service.requester_clients.as_ref().unwrap(),
            &["documents-mandate-check"]
        );
        assert_eq!(service.actor_kind, Some(ActorKind::Service));
        assert_eq!(service.scopes, ["mandates:verify"]);
        assert_eq!(service.purposes, ["delivery"]);
        assert_eq!(facts.facts.claims["registry_purpose"], ClaimType::String);
        assert_eq!(service.required_claims, ["service_id"]);
        assert_eq!(facts.principal_claims[id], "service_id");

        let grants = explanation["mandateChecks"].as_array_mut().unwrap();
        let mut conflicting = grants[0].clone();
        conflicting["requiredPurposes"] = json!(["review"]);
        grants.push(conflicting);
        let error = breg_explanation(&explanation, "https://issuer.example.test", "urn:breg")
            .err()
            .unwrap();
        assert!(error
            .to_string()
            .contains("different direct token requirements"));
    }

    #[test]
    fn breg_facts_treat_only_a_supported_scalar_subject_as_implicit() {
        let mut explanation = json!({
            "claimContract": {"principalClaims": ["sub"], "directClaims": {
                "sub": {"fieldType": {"type": "string"}, "multiValue": false, "uses": [{"profileId": "reader"}]},
                "district": {"fieldType": {"type": "string"}, "multiValue": false, "uses": [{"profileId": "reader"}]}
            }},
            "recordTypes": [{"profiles": [{"id": "reader", "requiredScopes": ["read"], "principalClaim": "sub"}]}],
            "statisticalDatasets": [], "actions": {"actions": []}
        });
        let facts =
            breg_explanation(&explanation, "https://issuer.example.test", "urn:breg").unwrap();
        assert_eq!(facts.principal_claims["reader"], "sub");
        assert_eq!(facts.facts.access_profiles[0].required_claims, ["district"]);
        assert_eq!(
            facts.facts.claims,
            BTreeMap::from([("district".to_owned(), ClaimType::String)])
        );
        for (kind, multi) in [
            ("string", true),
            ("int64", false),
            ("structured", false),
            ("unknown", false),
        ] {
            let subject = &mut explanation["claimContract"]["directClaims"]["sub"];
            subject["fieldType"]["type"] = json!(kind);
            subject["multiValue"] = json!(multi);
            let error = breg_explanation(&explanation, "https://issuer.example.test", "urn:breg");
            assert!(
                error.err().unwrap().to_string().contains("scalar subject"),
                "{kind}/{multi}"
            );
        }
        explanation["claimContract"]["directClaims"]["sub"]["fieldType"] = Value::Null;
        assert!(breg_explanation(&explanation, "https://issuer.example.test", "urn:breg").is_err());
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
            "reader": {"actsAs": "requester", "requesterClients": ["worker", "other-client"], "subjects": ["fixture-user", "another-user"],
                "requiredScopes": ["read"]},
            "other": {"actsAs": "requester", "requesterClients": ["other-client"], "subjects": ["other-user"],
                "requiredScopes": ["write"]},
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
                "reader": {"actsAs": "requester", "requesterClients": ["worker"], "subjects": ["fixture-user"],
                    "requiredScopes": ["read"]},
            })
        );
        plan.people.get_mut("worker").unwrap().subject = "unlisted".to_owned();
        assert!(coordinator_profiles_for_run(&runtime, &plan).is_err());
    }

    #[test]
    fn adapter_facts_audit_through_the_shared_writer_block() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("runtime.example.yaml"), "endpoints: []\n").unwrap();
        let plan: ProductPlan = serde_json::from_value(json!({
            "product": "adapter", "project": ".", "audience": "urn:adapter",
        }))
        .unwrap();
        let config = runtime_for_facts(
            &plan,
            root.path(),
            root.path(),
            &root.path().join("package"),
            "https://issuer.example.test",
            &BTreeSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            config["audit"]["hashKeyRef"], "secret:file/audit-key",
            "{config}"
        );
        assert_eq!(config["audit"]["destination"], "file", "{config}");
        assert!(config["audit"]["path"].is_string(), "{config}");
        assert_eq!(config["audit"]["retentionDays"], 90, "{config}");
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
            assert_eq!(
                config["apiVersion"],
                "id.registrystack.org/formats/casework/runtime/v1"
            );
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
    fn scheduling_facts_declare_each_hook_destination_start_binds() {
        let root = tempfile::tempdir().unwrap();
        let plan: ProductPlan = serde_json::from_value(json!({
            "product": "scheduling", "project": ".", "audience": "urn:scheduling",
        }))
        .unwrap();
        let facts = |scheduling: Value| {
            std::fs::write(
                root.path().join("scheduling.yaml"),
                serde_json::to_vec(&scheduling).unwrap(),
            )
            .unwrap();
            runtime_for_facts(
                &plan,
                root.path(),
                root.path(),
                &root.path().join("package"),
                "https://issuer.example.test",
                &BTreeSet::new(),
                None,
            )
            .unwrap()
        };

        let config = facts(json!({"hooks": {
            "appointment-observer": {"handler": {"type": "url", "destinationId": "appointment-events"}},
            "cancellation-observer": {"handler": {"type": "url", "destinationId": "appointment-events"}},
            "reminder-observer": {"handler": {"type": "url", "destinationId": "reminder-events"}},
        }}));
        let hooks = config["destinations"]["hooks"].as_object().unwrap();
        let bound =
            super::super::products::signed_hook_destinations(Product::Scheduling, root.path())
                .unwrap();
        assert_eq!(
            hooks.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            bound.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        );
        assert_eq!(
            ["appointment-events", "reminder-events"]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            hooks.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        );
        for (id, destination) in hooks {
            assert!(destination["url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/events/{id}")));
            assert!(destination["hmacSha256KeyRef"]
                .as_str()
                .unwrap()
                .starts_with("secret:file/"));
        }

        let unhooked = facts(json!({"services": {}}));
        assert!(unhooked.get("destinations").is_none(), "{unhooked}");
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
                |_| Ok(()),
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
