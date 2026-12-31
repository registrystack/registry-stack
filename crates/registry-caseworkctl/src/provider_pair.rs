// SPDX-License-Identifier: Apache-2.0
//! Offline native producer agreement and read-only pairing. Never writes the producer.
use anyhow::{bail, Context, Result};
use registry_casework_breg::{BregContextExport, DESCRIPTION_API_VERSION, DESCRIPTION_KIND};
use registry_casework_core::{ContentDigest, ReviewContextContract, ReviewContextPolicy};
use registry_platform_config::{sha256_uri, verify_package, PackageLimits, VerifiedPackage};
use registry_platform_yaml::Report;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path, process::Command};
mod projection;

/// Closed pairing causes keep diagnostics useful without rendering peer output.
#[derive(Debug)]
pub(super) enum PairingFailure {
    ContractMismatch { path: String },
    UnservedCapability { path: String },
    VersionMismatch,
    NativePackageRefused,
    AccessRefused,
    PackageChanged,
    ActionIdInvalid,
    ActionNotExported,
    ProviderNotDeclared,
    ProviderNotPaired { path: String },
    DescriptionPathInvalid { path: String },
}

impl PairingFailure {
    pub(super) fn diagnostic(&self) -> (&'static str, &str, &'static str, &'static str) {
        match self {
            Self::ContractMismatch { path } => (
                "casework.provider-pair.contract-mismatch", path,
                "policy context contract does not match the native export",
                "Run caseworkctl provider refresh for this provider with the BReg project that built this package. It shows what reviewers gain and lose, and --apply copies the changed contract into the project. Then pair again.",
            ),
            Self::UnservedCapability { path } => (
                "casework.provider-pair.unserved-capability", path,
                "native BReg provider cannot expose the requested service-purpose capability",
                "Remove the unserved capability at this path or select a provider that serves it, then pair again.",
            ),
            Self::VersionMismatch => (
                "casework.provider-pair.version-mismatch", "--bregctl-bin",
                "bregctl must be the same Registry Stack release as caseworkctl",
                "Select a bregctl executable from the same Registry Stack release with --bregctl-bin, then pair again.",
            ),
            Self::NativePackageRefused => (
                "casework.provider-pair.native-package-refused", "--breg-package",
                "bregctl refused the native producer package",
                "Run bregctl check --package for the selected package, correct its reported refusal, then pair again.",
            ),
            Self::AccessRefused => (
                "casework.provider-pair.access-refused", "--bregctl-bin",
                "bregctl did not provide the verified package's Action permissions",
                "Run bregctl --format json explain access --package DIR with the matching release, correct the reported problem and retry.",
            ),
            Self::PackageChanged => (
                "casework.provider-pair.package-changed", "/packageDigest",
                "the BReg package digest differs between verification and access inspection",
                "Keep the same verified BReg package in place throughout the check and retry.",
            ),
            Self::ActionIdInvalid => (
                "casework.provider-pair.action-id-invalid", "--action-id",
                "the native Action ID must be a local identifier",
                "Select one local Action ID from the checked native producer package, then pair again.",
            ),
            Self::ActionNotExported => (
                "casework.provider-pair.action-not-exported", "--action-id",
                "the selected native Action exports no review-context schema",
                "Select an Action with a native review-context export, or author that export in BReg and rebuild its package, then pair again.",
            ),
            Self::ProviderNotDeclared => (
                "casework.provider-pair.provider-not-declared", "--provider-id",
                "the selected context provider is not declared",
                "Select one context provider declared by the Casework project, then pair again.",
            ),
            Self::ProviderNotPaired { path } => (
                "casework.provider-pair.provider-not-paired", path,
                "the selected context provider has no retained native export",
                "Run caseworkctl provider pair --apply for this provider, then retry the comparison.",
            ),
            Self::DescriptionPathInvalid { path } => (
                "casework.provider-pair.description-path-invalid", path,
                "the provider description must stay below context-providers",
                "Choose a normalized description path below context-providers, then pair again.",
            ),
        }
    }
}

impl std::fmt::Display for PairingFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.diagnostic().2)
    }
}
impl std::error::Error for PairingFailure {}

#[derive(Debug)]
pub(super) struct BregctlLaunch {
    pub(super) path: std::path::PathBuf,
    operation: &'static str,
}

impl std::fmt::Display for BregctlLaunch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.operation)
    }
}

fn verify(package: &Path, bregctl: &Path) -> Result<(Value, VerifiedPackage)> {
    let run_helper = |command: &mut Command, operation| {
        command.output().with_context(|| BregctlLaunch {
            path: bregctl.to_owned(),
            operation,
        })
    };
    let version = run_helper(Command::new(bregctl).arg("--version"), "starting bregctl")?;
    let version = std::str::from_utf8(&version.stdout)?.trim();
    if !version.ends_with(registry_platform_buildinfo::DISPLAY_VERSION) {
        return Err(PairingFailure::VersionMismatch.into());
    }
    let output = run_helper(
        Command::new(bregctl)
            .args(["--format", "json", "check", "--package"])
            .arg(package),
        "checking the native BReg package",
    )?;
    if !output.status.success() {
        return Err(crate::child_report_failure(
            output.status,
            PairingFailure::NativePackageRefused,
        ));
    }
    let report: Value = serde_json::from_slice(&output.stdout)?;
    if report["ok"] != true {
        bail!("native package check did not confirm a valid package");
    }
    // The checked producer package may be a mutable directory. Capture its
    // envelope and compare every imported byte to that exact verified digest.
    let verified = verify_package(package, &PackageLimits::default(), "bregctl package")?;
    if report["packageDigest"].as_str() != Some(verified.digest()) {
        bail!("native producer package changed after bregctl checked it");
    }
    Ok((report, verified))
}
fn captured_native_file(
    package: &Path,
    verified: &VerifiedPackage,
    relative: &str,
) -> Result<Vec<u8>> {
    let bytes = crate::project::read_package_input(&crate::project::project_input_path(
        package, relative,
    )?)?;
    if verified.file_digest(relative).as_deref() != Some(sha256_uri(&bytes).as_str()) {
        bail!("native producer package file changed after verification");
    }
    Ok(bytes)
}
fn native_export(
    package: &Path,
    action: &str,
    namespace: &str,
    verified: &VerifiedPackage,
) -> Result<BregContextExport> {
    if registry_platform_yaml::LocalId::new(action).is_err() {
        return Err(PairingFailure::ActionIdInvalid.into());
    }
    let index: Value = serde_json::from_slice(&captured_native_file(
        package,
        verified,
        "generated/review-context-schemas/index.json",
    )?)?;
    let index = index
        .as_object()
        .context("native review-context index is not an object")?;
    let contract = index.get(action).ok_or(PairingFailure::ActionNotExported)?;
    let path = contract["path"]
        .as_str()
        .context("native action exports no review-context schema")?;
    context_export(
        captured_native_file(package, verified, path)?,
        ReviewContextContract {
            id: contract["id"]
                .as_str()
                .context("native schema lacks contract ID")?
                .into(),
            revision: ContentDigest::parse(
                contract["revision"]
                    .as_str()
                    .context("native schema lacks revision")?,
            )?,
            schema_digest: ContentDigest::parse(
                contract["digest"]
                    .as_str()
                    .context("native schema lacks digest")?,
            )?,
        },
        namespace,
        action,
    )
}

pub(super) fn context_export(
    schema_bytes: Vec<u8>,
    contract: ReviewContextContract,
    namespace: &str,
    action: &str,
) -> Result<BregContextExport> {
    let schema_bytes = String::from_utf8(schema_bytes)?;
    let schema: Value = serde_json::from_str(&schema_bytes)?;
    let export = BregContextExport {
        api_version: DESCRIPTION_API_VERSION.into(),
        kind: DESCRIPTION_KIND.into(),
        source_namespace: namespace.into(),
        action_id: action.into(),
        context_id: schema["x-registry-review-context"]["contextId"]
            .as_str()
            .context("native schema lacks context ID")?
            .into(),
        contract,
        schema,
        schema_bytes,
    };
    export.check()?;
    Ok(export)
}

pub(super) fn encode_export(export: &BregContextExport) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(export)
}

pub(super) fn compare(
    project: &Path,
    package: &Path,
    provider_id: Option<&str>,
    bregctl: &Path,
    sessions: &BTreeMap<String, String>,
) -> Result<Value> {
    let decoded = crate::project::read_project(project)?;
    let policy = &decoded.value;
    let (report, verified) = verify(package, bregctl)?;
    let access = projection::Access::explain(package, &verified, bregctl)?;
    let mut findings = Report::default();
    let mut compared = Vec::new();
    for provider in &policy.context_providers {
        if provider_id.is_some_and(|id| id != provider.id) {
            continue;
        }
        let description =
            provider
                .description
                .as_deref()
                .ok_or_else(|| PairingFailure::ProviderNotPaired {
                    path: format!("/contextProviders/{}/description", provider.id),
                })?;
        let export = crate::project::read_context_export(project, description)?;
        let native = native_export(
            package,
            &export.action_id,
            &provider.source_namespace,
            &verified,
        )?;
        if native.contract != export.contract || native.schema_bytes != export.schema_bytes {
            return Err(PairingFailure::ContractMismatch {
                path: format!("/contextProviders/{}/description", provider.id),
            }
            .into());
        }
        for review in &policy.review_policies {
            if let ReviewContextPolicy::CurrentSource {
                provider: id,
                contract,
            } = &review.context
            {
                if id == &provider.id && contract != &native.contract {
                    return Err(PairingFailure::ContractMismatch {
                        path: format!("/reviewPolicies/{}/context/contract", review.id),
                    }
                    .into());
                }
            }
        }
        access.check(
            &decoded,
            provider,
            &native,
            sessions.get(&provider.deployment_ref).map(String::as_str),
            &mut findings,
        )?;
        compared.push(json!({"providerId":provider.id,"contextContract":native.contract,"registryRevision":report["registryRevision"],"schemaDigest":sha256_uri(native.schema_bytes.as_bytes())}));
    }
    if findings.has_errors() {
        return Err(findings.into());
    }
    if compared.is_empty() {
        return Err(PairingFailure::ProviderNotDeclared.into());
    }
    Ok(
        json!({"package":package,"packageDigest":verified.digest(),"agreements":compared,"networkAccess":false,"databaseAccess":false}),
    )
}
pub(super) fn pairing_description(
    provider: &registry_casework_core::ReviewContextProviderPolicy,
) -> Result<String> {
    let relative = provider
        .description
        .clone()
        .unwrap_or_else(|| format!("context-providers/{}.json", provider.id));
    if !relative.starts_with("context-providers/") || relative.contains("..") {
        return Err(PairingFailure::DescriptionPathInvalid {
            path: format!("/contextProviders/{}/description", provider.id),
        }
        .into());
    }
    Ok(relative)
}

pub(super) fn policy_with_description(
    mut document: Value,
    original: &[u8],
    id: &str,
    relative: &str,
) -> Result<Vec<u8>> {
    let providers = document["contextProviders"]
        .as_object_mut()
        .context("contextProviders is required")?;
    providers.get_mut(id).context("provider disappeared")?["description"] = json!(relative);
    let header: String = std::str::from_utf8(original)?
        .split_inclusive('\n')
        .take_while(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
        .collect();
    Ok(format!("{header}{}", serde_norway::to_string(&document)?).into_bytes())
}

pub(super) fn pair(
    project: &Path,
    id: &str,
    package: &Path,
    action: &str,
    bregctl: &Path,
    apply: bool,
) -> Result<Value> {
    let decoded = crate::project::read_project(project)?;
    let policy = &decoded.value;
    let provider = policy
        .context_providers
        .iter()
        .find(|p| p.id == id)
        .ok_or(PairingFailure::ProviderNotDeclared)?;
    let (report, verified) = verify(package, bregctl)?;
    let export = native_export(package, action, &provider.source_namespace, &verified)?;
    for review in &policy.review_policies {
        if let ReviewContextPolicy::CurrentSource {
            provider: id,
            contract,
        } = &review.context
        {
            if id == &provider.id && contract != &export.contract {
                return Err(PairingFailure::ContractMismatch {
                    path: format!("/reviewPolicies/{}/context/contract", review.id),
                }
                .into());
            }
        }
    }
    if provider
        .capabilities
        .iter()
        .any(|cap| !registry_casework_breg::SERVED_CAPABILITIES.contains(cap))
    {
        return Err(PairingFailure::UnservedCapability {
            path: format!("/contextProviders/{}/capabilities", provider.id),
        }
        .into());
    }
    let access = projection::Access::explain(package, &verified, bregctl)?;
    let mut findings = Report::default();
    access.check(&decoded, provider, &export, None, &mut findings)?;
    if findings.has_errors() {
        return Err(findings.into());
    }
    let relative = pairing_description(provider)?;
    let file = project.join(&relative);
    if apply {
        fs::create_dir_all(file.parent().context("export path has no parent")?)?;
        let document = decoded.document.to_json_value();
        let bytes = encode_export(&export)?;
        // Both replacements are prepared before mutation and never change BReg inputs.
        // An existing description already names this exact destination. Leave
        // authored bytes untouched in that common re-pairing case. Otherwise
        // normalize the YAML body, retaining its schema modeline and header notes.
        let staged = if provider.description.as_deref() == Some(relative.as_str()) {
            None
        } else {
            let original = crate::project::read_package_input(&project.join("casework.yaml"))?;
            let policy_bytes = policy_with_description(document, &original, id, &relative)?;
            let staged = tempfile::NamedTempFile::new_in(project)?;
            fs::write(staged.path(), policy_bytes)?;
            Some(staged)
        };
        fs::write(&file, bytes)?;
        if let Some(staged) = staged {
            staged.persist(project.join("casework.yaml"))?;
        }
    }
    let task_profile = provider
        .service_profiles
        .get(&registry_casework_core::ReviewContextCapability::TaskGrantContext);
    Ok(json!({
        "ok":true,"command":"provider pair","applied":apply,"providerId":id,
        "description":relative,"contract":export.contract,
        "registryRevision":report["registryRevision"],
        "readerAuthority":{"profile":provider.service_profiles.get(&registry_casework_core::ReviewContextCapability::ServiceStatus),"operation":"get-review-status","sourceWrites":false},
        "taskGrantAuthority":task_profile.map(|profile| json!({"profile":profile,"operation":"get-task-grant-context","sourceWrites":false})),
        "next":if task_profile.is_some() {"Bind the provider endpoint and its distinct statusProfile and taskGrantProfile settings in runtime.yaml."} else {"Bind the provider endpoint and status-reader secret references in runtime.yaml."}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prospective_pair_checks_the_generated_export_against_the_package_file_limit() {
        use registry_breg::{
            compiler::{compile_project_with_assets, CompileProfile},
            contract::{parse_project_json, ModuleAssetSource},
        };

        const INDEX: &str = "generated/review-context-schemas/index.json";
        const SCHEMA: &str = "generated/review-context-schemas/correct-address.schema.json";
        const PROVIDER: &str = "facility-proposal-context";
        const DESCRIPTION: &str = "context-providers/facility-proposal-context.json";
        let authored = include_bytes!("../../../products/breg/examples/facility/registry.yaml");
        let breg = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(authored)
            .unwrap()
            .unwrap()
            .to_json_value();
        let assets = [ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/examples/facility/plans/correct-address.rhai"
            )
            .to_vec(),
        }];

        for (items, fits) in [(14_300, true), (14_500, false)] {
            let mut annotation = json!(vec![0; items]);
            // Both the projection and its binding carry this schema. The
            // binding's deepest array items are at Casework's depth limit.
            for _ in 0..8 {
                annotation = json!([annotation]);
            }
            let mut breg = breg.clone();
            let action = &mut breg["actions"]["correct-address"];
            action["inputs"].as_array_mut().unwrap().push(json!({
                "id": "details", "type": "structured", "maximumBytes": 64,
                "classification": "internal",
                "schema": {"type": "object", "additionalProperties": false, "x-annotation": annotation},
            }));
            action["execution"]["proposal"]["reviewContext"]["fields"]["details"] =
                json!({"type": "input", "input": "details"});
            let profiles = &mut breg["accessProfiles"];
            profiles["facility-correction-author"]["permissions"]["proposals"][0]["readableInputs"]
                .as_array_mut()
                .unwrap()
                .push(json!("details"));
            profiles["proposal-reviewer"]["permissions"]["proposals"][0]["readableContextFields"]
                .as_array_mut()
                .unwrap()
                .push(json!("details"));
            let source = parse_project_json(&serde_json::to_vec(&breg).unwrap()).unwrap();
            let compiled =
                compile_project_with_assets(&source, &[], &assets, CompileProfile::Production)
                    .unwrap();
            let artifacts = compiled.artifacts();
            let producer_inputs = [INDEX, SCHEMA]
                .into_iter()
                .map(|path| (path.to_owned(), artifacts.get(path).unwrap().bytes.clone()))
                .collect();
            let scratch = crate::canonical_tempdir();
            let native = scratch.path().join("producer");
            let verified = registry_platform_config::write_package(
                &native,
                &producer_inputs,
                None,
                &PackageLimits::default(),
                "test producer package",
            )
            .unwrap();
            let export =
                native_export(&native, "correct-address", "facility-registry", &verified).unwrap();
            let encoded = serde_json::to_vec_pretty(&export).unwrap();
            assert!(export.schema_bytes.len() <= 64 * 1024);
            assert_eq!(
                encoded.len() as u64 <= registry_casework::package_limits().max_file_bytes,
                fits
            );

            let project = scratch.path().join("review");
            crate::project::init(&project, "canonical-review").unwrap();
            let policy_file = project.join("casework.yaml");
            let mut policy = crate::project::read_project(&project)
                .unwrap()
                .document
                .to_json_value();
            policy["reviewPolicies"]["facility-address-review"]["context"]["contract"] =
                json!(export.contract);
            fs::write(
                project.join("schemas/correct-address.schema.json"),
                &export.schema_bytes,
            )
            .unwrap();
            let authored = serde_norway::to_string(&policy).unwrap();
            fs::write(&policy_file, &authored).unwrap();
            crate::project::check(&project, false, true).unwrap();

            let description_file = project.join(DESCRIPTION);
            let preflight = crate::project::check_review_package(&project, &[PROVIDER]);
            assert_eq!(fs::read_to_string(&policy_file).unwrap(), authored);
            assert!(!description_file.exists());

            let paired =
                policy_with_description(policy, authored.as_bytes(), PROVIDER, DESCRIPTION)
                    .unwrap();
            fs::create_dir(description_file.parent().unwrap()).unwrap();
            fs::write(&policy_file, &paired).unwrap();
            // A valid compact description can already be present. Automatic
            // pairing will replace it with the bytes of its own encoder.
            let existing = serde_json::to_vec(&export).unwrap();
            fs::write(&description_file, &existing).unwrap();
            let replacement = crate::project::check_review_package(&project, &[PROVIDER]);
            assert_eq!(fs::read(&description_file).unwrap(), existing);
            assert_eq!(fs::read(&policy_file).unwrap(), paired);

            fs::write(&description_file, &encoded).unwrap();
            let packaged = crate::project::package_dry_run(&project, None);
            assert_eq!(packaged.is_ok(), fits, "{packaged:?}");
            for result in [preflight, replacement] {
                if fits {
                    result.unwrap();
                } else {
                    let error = result.unwrap_err();
                    let report = crate::configuration_report(&error).unwrap();
                    assert_eq!(report.diagnostics()[0].code, "caseworkctl.refused");
                }
            }
        }
    }

    #[test]
    fn prospective_pair_accepts_the_exact_pinned_inline_display_schema() {
        let scratch = crate::canonical_tempdir();
        let project = scratch.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let mut policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let schema = fs::read(project.join("schemas/correct-address.schema.json")).unwrap();
        policy["reviewPolicies"]["facility-address-review"]["displaySchema"] =
            serde_json::from_slice(&schema).unwrap();
        fs::write(
            project.join("casework.yaml"),
            serde_norway::to_string(&policy).unwrap(),
        )
        .unwrap();

        crate::project::check_review_package(&project, &["facility-proposal-context"]).unwrap();
        assert!(!project.join("context-providers").exists());
    }

    #[test]
    fn prospective_pairs_are_checked_together() {
        let scratch = crate::canonical_tempdir();
        let project = scratch.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let mut policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let mut second = policy["contextProviders"]["facility-proposal-context"].clone();
        second["deploymentRef"] = json!("second-slot");
        policy["contextProviders"]["second"] = second;
        let policy_file = project.join("casework.yaml");
        let authored = serde_norway::to_string(&policy).unwrap();
        fs::write(&policy_file, &authored).unwrap();

        let both = ["facility-proposal-context", "second"];
        crate::project::check_review_package(&project, &both).unwrap();
        assert_eq!(fs::read_to_string(&policy_file).unwrap(), authored);
        assert!(!project.join("context-providers").exists());

        // An input at the destination of either provider refuses both.
        fs::create_dir(project.join("context-providers")).unwrap();
        fs::write(project.join("context-providers/second.json"), "{}").unwrap();
        let occupied = crate::project::check_review_package(&project, &both).unwrap_err();
        assert!(matches!(
            occupied.downcast_ref::<crate::project::ProjectRefusal>(),
            Some(crate::project::ProjectRefusal::ReviewPackageDestination)
        ));
    }

    #[test]
    fn prospective_pair_accepts_a_provider_without_a_review_pin() {
        const PROVIDER: &str = "facility-proposal-context";
        const DESCRIPTION: &str = "context-providers/facility-proposal-context.json";
        let scratch = crate::canonical_tempdir();
        let project = scratch.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let mut policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let review = policy["reviewPolicies"]
            .as_object_mut()
            .unwrap()
            .remove("facility-address-review")
            .unwrap();
        policy["trustedProducers"]
            .as_object_mut()
            .unwrap()
            .remove("facility-registry")
            .unwrap();
        let policy_file = project.join("casework.yaml");
        let authored = serde_norway::to_string(&policy).unwrap();
        fs::write(&policy_file, &authored).unwrap();

        let default = crate::project::check_review_package(&project, &[PROVIDER]).unwrap();
        assert_eq!(default["policyBindings"].as_array().unwrap().len(), 1);
        assert_eq!(default["policyBindings"][0]["id"], "decision");
        assert_eq!(default["networkAccess"], false);
        assert_eq!(default["databaseAccess"], false);
        assert_eq!(fs::read_to_string(&policy_file).unwrap(), authored);
        assert!(!project.join("context-providers").exists());

        let export = context_export(
            fs::read(project.join("schemas/correct-address.schema.json")).unwrap(),
            serde_json::from_value(review["context"]["contract"].clone()).unwrap(),
            "facility-registry",
            "correct-address",
        )
        .unwrap();
        let export = serde_json::to_vec(&export).unwrap();
        let description = project.join(DESCRIPTION);
        fs::create_dir(description.parent().unwrap()).unwrap();
        fs::write(&description, &export).unwrap();
        let collision = crate::project::check_review_package(&project, &[PROVIDER]).unwrap_err();
        assert!(matches!(
            collision.downcast_ref::<crate::project::ProjectRefusal>(),
            Some(crate::project::ProjectRefusal::ReviewPackageDestination)
        ));
        assert_eq!(fs::read(&description).unwrap(), export);
        assert_eq!(fs::read_to_string(&policy_file).unwrap(), authored);

        let paired =
            policy_with_description(policy, authored.as_bytes(), PROVIDER, DESCRIPTION).unwrap();
        fs::write(&policy_file, &paired).unwrap();
        let declared = crate::project::check_review_package(&project, &[PROVIDER]).unwrap();
        assert_eq!(declared["policyBindings"], default["policyBindings"]);
        assert_eq!(declared["networkAccess"], false);
        assert_eq!(declared["databaseAccess"], false);
        let package = crate::project::package_dry_run(&project, None).unwrap();
        assert_eq!(package["files"], json!(["casework.yaml", DESCRIPTION]));
        assert_eq!(fs::read(&description).unwrap(), export);
        assert_eq!(fs::read(&policy_file).unwrap(), paired);
    }

    #[test]
    fn prospective_pair_checks_the_owner_package_namespace() {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let provider = "facility-proposal-context";
        let directory = "context-providers";
        let schema_bytes = fs::read(project.join("schemas/correct-address.schema.json")).unwrap();
        let schema: Value = serde_json::from_slice(&schema_bytes).unwrap();
        let export = serde_json::to_vec(&json!({
            "apiVersion": DESCRIPTION_API_VERSION, "kind": DESCRIPTION_KIND,
            "sourceNamespace": "facility-registry", "actionId": "correct-address",
            "contextId": "facility-address-context",
            "contract": {"id": schema["$id"], "revision": schema["x-registry-definition-revision"],
                         "schemaDigest": sha256_uri(&schema_bytes)},
            "schema": schema, "schemaBytes": std::str::from_utf8(&schema_bytes).unwrap(),
        }))
        .unwrap();

        for (description, display, allowed) in [
            ("REVISION", None, false),
            ("REVISION/provider.json", None, false),
            ("revision/provider.json", None, false),
            ("SHA256SUMS", None, false),
            ("SHA256SUMS/provider.json", None, false),
            ("sha256sums/provider.json", None, false),
            (
                "context-providers/Facility-proposal-context.json",
                None,
                false,
            ),
            ("Context-Providers/independent.json", None, false),
            (
                "retained.json",
                Some("Context-Providers/display.json"),
                false,
            ),
            (
                "context-providers/Ordinary name, résumés.json",
                Some("schemas/display.json"),
                true,
            ),
        ] {
            // Use a fresh project so that differently cased directory names are
            // never materialized together, even on a case-insensitive host.
            let scratch = tempfile::tempdir_in(temporary.path()).unwrap();
            let project = scratch.path().join("project");
            crate::project::init(&project, "canonical-review").unwrap();
            let mut authored = policy.clone();
            let mut retained = authored["contextProviders"][provider].clone();
            retained["description"] = json!(description);
            retained["deploymentRef"] = json!("retained-slot");
            authored["contextProviders"]["retained"] = retained;
            let path = project.join(description);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &export).unwrap();
            if let Some(display) = display {
                let path = project.join(display);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, &schema_bytes).unwrap();
                authored["reviewPolicies"]["facility-address-review"]["displaySchema"] =
                    json!({"$ref": display});
            }
            let bytes = serde_norway::to_string(&authored).unwrap();
            let policy_file = project.join("casework.yaml");
            fs::write(&policy_file, &bytes).unwrap();
            crate::project::check(&project, false, false).unwrap();
            let result = crate::project::check_review_package(&project, &[provider]);
            if allowed {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                let report = crate::configuration_report(&error).expect("package refusal report");
                assert_eq!(
                    report.diagnostics()[0].message,
                    "The prospective Casework package inputs cannot be packaged.",
                    "{description}"
                );
            }
            assert_eq!(fs::read_to_string(&policy_file).unwrap(), bytes);
            assert_eq!(fs::read(path).unwrap(), export);
            if allowed {
                let relative = format!("{directory}/{provider}.json");
                let selected = project.join(&relative);
                assert!(!selected.exists());
                fs::write(&selected, &export).unwrap();
                let paired =
                    policy_with_description(authored, bytes.as_bytes(), provider, &relative)
                        .unwrap();
                fs::write(&policy_file, paired).unwrap();
                let packaged = crate::project::package_dry_run(&project, None).unwrap();
                let mut expected = [
                    "casework.yaml",
                    description,
                    display.unwrap(),
                    relative.as_str(),
                ];
                expected.sort_unstable();
                assert_eq!(packaged["files"], json!(expected));

                // Explicit bindings may retain a single authored export used
                // by two providers when the owner validates it for both.
                let mut shared = crate::project::read_project(&project)
                    .unwrap()
                    .document
                    .to_json_value();
                shared["contextProviders"]["retained"]["description"] = json!(relative);
                fs::write(&policy_file, serde_norway::to_string(&shared).unwrap()).unwrap();
                crate::project::check_review_package(&project, &[provider]).unwrap();
                let packaged = crate::project::package_dry_run(&project, None).unwrap();
                let mut expected = ["casework.yaml", display.unwrap(), relative.as_str()];
                expected.sort_unstable();
                assert_eq!(packaged["files"], json!(expected));
            }
        }
    }

    #[test]
    fn prospective_pair_refuses_to_replace_a_display_schema() {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let provider = "facility-proposal-context";
        let relative = "context-providers/facility-proposal-context.json";
        let mut policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let display = project.join(relative);
        fs::create_dir_all(display.parent().unwrap()).unwrap();
        let schema = fs::read(project.join("schemas/correct-address.schema.json")).unwrap();
        fs::write(&display, &schema).unwrap();
        policy["reviewPolicies"]["facility-address-review"]["displaySchema"] =
            json!({"$ref": relative});
        fs::write(
            project.join("casework.yaml"),
            serde_norway::to_string(&policy).unwrap(),
        )
        .unwrap();
        crate::project::check(&project, false, false).unwrap();

        let error = crate::project::check_review_package(&project, &[provider]).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<crate::project::ProjectRefusal>(),
            Some(crate::project::ProjectRefusal::ReviewPackageDestination)
        ));
        assert_eq!(fs::read(display).unwrap(), schema);
    }

    #[test]
    fn prospective_pair_reports_package_warnings_as_a_domain_refusal() {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let policy_file = project.join("casework.yaml");
        let mut policy = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        policy["queues"]["decisions"]["label"] =
            policy["queues"]["facility-addresses"]["label"].clone();
        fs::write(&policy_file, serde_norway::to_string(&policy).unwrap()).unwrap();
        let unpaired = crate::project::check(&project, false, false).unwrap();
        assert!(unpaired["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["severity"] == "warning"));

        let error = crate::project::check_review_package(&project, &["facility-proposal-context"])
            .unwrap_err();
        let report = crate::configuration_report(&error).unwrap();
        assert!(report.has_errors());
        assert_eq!(report.diagnostics()[0].code, "caseworkctl.refused");
    }

    #[test]
    fn pairing_preserves_schema_header_exact_pins_and_existing_description_bytes() {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let policy_file = project.join("casework.yaml");
        let with_header_note = fs::read_to_string(&policy_file).unwrap().replacen(
            '\n',
            "\n# Retain this offline authoring header.\n",
            1,
        );
        fs::write(&policy_file, with_header_note).unwrap();
        let original = fs::read(&policy_file).unwrap();
        let original_value = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let package = temporary.path().join("native-package");
        let relative = "generated/review-context-schemas/correct-address.schema.json";
        fs::create_dir_all(package.join("generated/review-context-schemas")).unwrap();
        let schema_bytes = fs::read(project.join("schemas/correct-address.schema.json")).unwrap();
        let schema: Value = serde_json::from_slice(&schema_bytes).unwrap();
        fs::write(package.join(relative), &schema_bytes).unwrap();
        fs::write(
            package.join("generated/review-context-schemas/index.json"),
            serde_json::to_vec(&json!({"correct-address":{
                "id":schema["$id"],"revision":schema["x-registry-definition-revision"],
                "digest":sha256_uri(&schema_bytes),"path":relative}}))
            .unwrap(),
        )
        .unwrap();
        let verified = registry_platform_config::write_sum_file(
            &package,
            None,
            &PackageLimits::default(),
            "bregctl package",
        )
        .unwrap();
        // The fixture CLI supplies the version, package check and access report;
        // pair still verifies the sealed native bytes and compiled policy.
        let bregctl = temporary.path().join("bregctl");
        let access: Value = serde_json::from_str(include_str!(
            "../../../products/breg/examples/formats/explain/access-explanation.json"
        ))
        .unwrap();
        let report = json!({"ok":true,"command":"explain","packageDigest":verified.digest(),"explanation":access});
        fs::write(bregctl.with_extension("json"), report.to_string()).unwrap();
        crate::write_executable_stub(
            &bregctl,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  printf '%s\\n' 'bregctl {}'\nelif [ \"$3\" = explain ]; then\n  cat \"$0.json\"\nelse\n  printf '%s\\n' '{{\"ok\":true,\"packageDigest\":\"{}\"}}'\nfi\n",
                registry_platform_buildinfo::DISPLAY_VERSION,
                verified.digest()
            ),
        );
        let sums = fs::read(package.join("SHA256SUMS")).unwrap();
        let untouched = temporary.path().join("outside-destination.txt");
        fs::write(&untouched, b"preserved").unwrap();

        pair(
            &project,
            "facility-proposal-context",
            &package,
            "correct-address",
            &bregctl,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&policy_file).unwrap(), original);
        assert!(!project.join("context-providers").exists());
        pair(
            &project,
            "facility-proposal-context",
            &package,
            "correct-address",
            &bregctl,
            true,
        )
        .unwrap();
        let paired = fs::read_to_string(&policy_file).unwrap();
        assert!(paired.starts_with(
            std::str::from_utf8(&original)
                .unwrap()
                .lines()
                .next()
                .unwrap()
        ));
        assert!(paired.contains("# Retain this offline authoring header.\n"));
        assert!(paired.contains("\napiVersion: "));
        let description = project.join("context-providers/facility-proposal-context.json");
        let export: BregContextExport =
            serde_json::from_slice(&fs::read(&description).unwrap()).unwrap();
        assert_eq!(
            export.api_version,
            "id.registrystack.org/formats/casework/breg-context-export/v1"
        );
        assert_eq!(export.schema_bytes.as_bytes(), schema_bytes);
        let mut expected = original_value;
        expected["contextProviders"]["facility-proposal-context"]["description"] =
            json!("context-providers/facility-proposal-context.json");
        assert_eq!(
            crate::project::read_project(&project)
                .unwrap()
                .document
                .to_json_value(),
            expected
        );
        compare(
            &project,
            &package,
            Some("facility-proposal-context"),
            &bregctl,
            &BTreeMap::new(),
        )
        .unwrap();

        let export_bytes = fs::read(&description).unwrap();
        let with_comment = [b"# YAML comment\n".as_slice(), &export_bytes].concat();
        fs::write(&description, with_comment).unwrap();
        let comparison = compare(
            &project,
            &package,
            Some("facility-proposal-context"),
            &bregctl,
            &BTreeMap::new(),
        )
        .expect_err("agreement requires the runtime JSON grammar");
        assert!(matches!(
            comparison.downcast_ref::<crate::project::ProjectRefusal>(),
            Some(crate::project::ProjectRefusal::ProviderExportInvalid)
        ));
        let rejected_package = temporary.path().join("rejected-package");
        assert!(crate::project::package(&project, &rejected_package, None).is_err());
        assert!(!rejected_package.exists());
        fs::write(&description, export_bytes).unwrap();

        let retained = paired.replace(
            "trustedProducers:",
            "# Keep this body note when pairing again.\ntrustedProducers:",
        );
        fs::write(&policy_file, &retained).unwrap();
        pair(
            &project,
            "facility-proposal-context",
            &package,
            "correct-address",
            &bregctl,
            true,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&policy_file).unwrap(), retained);
        assert_eq!(fs::read(package.join("SHA256SUMS")).unwrap(), sums);
        assert_eq!(fs::read(package.join(relative)).unwrap(), schema_bytes);
        assert_eq!(fs::read(&untouched).unwrap(), b"preserved");

        fs::write(package.join(relative), b"{}").unwrap();
        assert!(pair(
            &project,
            "facility-proposal-context",
            &package,
            "correct-address",
            &bregctl,
            true
        )
        .is_err());
        assert_eq!(fs::read_to_string(&policy_file).unwrap(), retained);
        assert_eq!(fs::read(&untouched).unwrap(), b"preserved");
    }

    #[test]
    fn native_export_binds_the_context_source_without_a_registry_revision_pin() {
        let temporary = crate::canonical_tempdir();
        let relative = "generated/review-context-schemas/context.schema.json";
        let schema_path = temporary.path().join(relative);
        fs::create_dir_all(schema_path.parent().unwrap()).unwrap();
        let mut schema = json!({"$schema":"https://json-schema.org/draft/2020-12/schema",
            "$id":"urn:registry:breg:review-context:registry:correct-address:address",
            "type":"object","additionalProperties":false,"properties":{},
            "x-registry-review-context":{"registryId":"registry","sourceNamespace":"review-source",
                "actionId":"correct-address","contextId":"address"}});
        let revision = sha256_uri(&serde_json::to_vec(&schema).unwrap());
        schema["x-registry-definition-revision"] = json!(revision);
        let bytes = serde_json::to_vec(&schema).unwrap();
        fs::write(&schema_path, &bytes).unwrap();
        fs::write(
            temporary
                .path()
                .join("generated/review-context-schemas/index.json"),
            serde_json::to_vec(
                &json!({"correct-address":{"id":schema["$id"],"revision":revision,
                "digest":sha256_uri(&bytes),"path":relative}}),
            )
            .unwrap(),
        )
        .unwrap();
        let verified = registry_platform_config::write_sum_file(
            temporary.path(),
            None,
            &PackageLimits::default(),
            "bregctl package",
        )
        .unwrap();
        let export = native_export(
            temporary.path(),
            "correct-address",
            "review-source",
            &verified,
        )
        .unwrap();
        assert_eq!(export.source_namespace, "review-source");
        assert!(serde_json::to_value(export)
            .unwrap()
            .get("registryRevision")
            .is_none());
        assert!(native_export(
            temporary.path(),
            "correct-address",
            "other-source",
            &verified
        )
        .is_err());
    }

    #[test]
    fn producer_file_changed_after_package_check_is_refused() {
        let temporary = crate::canonical_tempdir();
        let relative = "generated/review-context-schemas/index.json";
        let path = temporary.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{}").unwrap();
        let verified = registry_platform_config::write_sum_file(
            temporary.path(),
            None,
            &PackageLimits::default(),
            "bregctl package",
        )
        .unwrap();
        assert_eq!(
            captured_native_file(temporary.path(), &verified, relative).unwrap(),
            b"{}"
        );
        fs::write(path, b"{\"changed\":true}").unwrap();
        let error = captured_native_file(temporary.path(), &verified, relative)
            .expect_err("a verified native package cannot change before import");
        let (exit, diagnostic) = crate::classify_failure(crate::CommandKind::Authoring, &error);
        assert_eq!(exit, crate::OPERATIONAL_FAILURE_EXIT);
        assert_eq!(diagnostic["code"], "caseworkctl.internal-error");
        assert!(!diagnostic.to_string().contains("changed"));
    }

    #[cfg(unix)]
    #[test]
    fn native_package_check_preserves_the_peer_exit_class() {
        let temporary = crate::canonical_tempdir();
        let bregctl = temporary.path().join("bregctl");
        for (child_exit, expected_code) in [
            (
                crate::DOMAIN_REFUSAL_EXIT,
                "casework.provider-pair.native-package-refused",
            ),
            (
                crate::OPERATIONAL_FAILURE_EXIT,
                "caseworkctl.peer-operational-failure",
            ),
        ] {
            crate::write_executable_stub(
                &bregctl,
                &format!(
                    "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  printf '%s\\n' 'bregctl {}'\n  exit 0\nfi\nprintf '%s\\n' '{{\"ok\":false}}'\nexit {child_exit}\n",
                    registry_platform_buildinfo::DISPLAY_VERSION
                ),
            );
            let error = verify(temporary.path(), &bregctl)
                .expect_err("the child package check was refused");
            let (exit, diagnostic) = crate::classify_failure(crate::CommandKind::Authoring, &error);
            assert_eq!(exit, child_exit, "child exit {child_exit}: {diagnostic}");
            assert_eq!(diagnostic["code"], expected_code);
        }
    }

    #[test]
    fn pairing_refusal_names_contract_mismatch() {
        pairing_refusal(
            "contract-mismatch",
            "/reviewPolicies/facility-address-review/context/contract",
            "contract",
        );
    }

    #[test]
    fn pairing_refusal_names_unserved_capability() {
        pairing_refusal(
            "unserved-capability",
            "/contextProviders/facility-proposal-context/capabilities",
            "capability",
        );
    }

    #[test]
    fn pairing_refusal_names_version_mismatch() {
        let flag = PairingFailure::VersionMismatch.diagnostic().1;
        pairing_refusal("version-mismatch", flag, "release");
        for arguments in [
            vec![
                "caseworkctl",
                "provider",
                "pair",
                "review",
                "--provider-id",
                "source",
                "--breg-package",
                "package",
                "--action-id",
                "submit",
                flag,
                "matching-bregctl",
            ],
            vec!["caseworkctl", "check", "review", flag, "matching-bregctl"],
        ] {
            crate::command()
                .try_get_matches_from(arguments)
                .expect("both commands accept the diagnostic's suggested flag");
        }
    }

    #[test]
    fn pairing_refuses_a_valid_action_id_without_a_native_context_export() {
        pairing_refusal("action-not-exported", "--action-id", "export");
    }

    #[test]
    fn pairing_an_undeclared_provider_is_a_typed_domain_refusal() {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let error = pair(
            &project,
            "undeclared-provider",
            &temporary.path().join("unused-package"),
            "correct-address",
            &temporary.path().join("unused-bregctl"),
            false,
        )
        .expect_err("an undeclared provider is refused before package inspection");
        let (exit, diagnostic) = crate::classify_failure(crate::CommandKind::Authoring, &error);
        assert_eq!(exit, crate::DOMAIN_REFUSAL_EXIT);
        assert_eq!(
            diagnostic["code"],
            "casework.provider-pair.provider-not-declared"
        );
        assert_eq!(diagnostic["path"], "--provider-id");
        assert_eq!(diagnostic["artifact"], "provider-pair");
        assert!(!diagnostic.to_string().contains("undeclared-provider"));
    }

    fn pairing_refusal(cause: &str, pointer: &str, message: &str) {
        let temporary = crate::canonical_tempdir();
        let project = temporary.path().join("review");
        crate::project::init(&project, "canonical-review").unwrap();
        let policy_file = project.join("casework.yaml");
        let with_header_note = fs::read_to_string(&policy_file).unwrap().replacen(
            '\n',
            "\n# Retain this offline authoring header.\n",
            1,
        );
        fs::write(&policy_file, with_header_note).unwrap();
        let original_value = crate::project::read_project(&project)
            .unwrap()
            .document
            .to_json_value();
        let package = temporary.path().join("native-package");
        let relative = "generated/review-context-schemas/correct-address.schema.json";
        fs::create_dir_all(package.join("generated/review-context-schemas")).unwrap();
        let schema_bytes = fs::read(project.join("schemas/correct-address.schema.json")).unwrap();
        let schema: Value = serde_json::from_slice(&schema_bytes).unwrap();
        fs::write(package.join(relative), &schema_bytes).unwrap();
        fs::write(
            package.join("generated/review-context-schemas/index.json"),
            serde_json::to_vec(&json!({"correct-address":{
                "id":schema["$id"],"revision":schema["x-registry-definition-revision"],
                "digest":sha256_uri(&schema_bytes),"path":relative}}))
            .unwrap(),
        )
        .unwrap();
        let verified = registry_platform_config::write_sum_file(
            &package,
            None,
            &PackageLimits::default(),
            "bregctl package",
        )
        .unwrap();
        // The fixture CLI supplies only the version/package-check report;
        // pair still verifies the sealed native bytes and compiled policy.
        let bregctl = temporary.path().join("bregctl");
        crate::write_executable_stub(
            &bregctl,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  printf '%s\\n' 'bregctl {}'\nelse\n  printf '%s\\n' '{{\"ok\":true,\"packageDigest\":\"{}\"}}'\nfi\n",
                registry_platform_buildinfo::DISPLAY_VERSION,
                verified.digest()
            ),
        );

        {
            let mut authored = original_value.clone();
            match cause {
                "contract-mismatch" => {
                    authored["reviewPolicies"]["facility-address-review"]["context"]["contract"]
                        ["revision"] = json!(format!("sha256:{}", "a".repeat(64)));
                }
                "unserved-capability" => {
                    authored["contextProviders"]["facility-proposal-context"]["capabilities"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("routing-context"));
                }
                "version-mismatch" => {
                    crate::write_executable_stub(
                        &bregctl,
                        "#!/bin/sh\nprintf '%s\\n' 'bregctl incompatible-release-canary'\n",
                    );
                }
                "action-not-exported" => {}
                _ => unreachable!(),
            }
            fs::write(&policy_file, serde_norway::to_string(&authored).unwrap()).unwrap();
            let action = if cause == "action-not-exported" {
                "valid-unknown-action"
            } else {
                "correct-address"
            };
            let error = pair(
                &project,
                "facility-proposal-context",
                &package,
                action,
                &bregctl,
                false,
            )
            .expect_err("pairing must refuse this configuration");
            let original_cause = match cause {
                "contract-mismatch" => "policy context contract does not match",
                "unserved-capability" => "native BReg provider cannot expose",
                "version-mismatch" => "bregctl must be the same",
                "action-not-exported" => "exports no review-context schema",
                _ => unreachable!(),
            };
            assert!(
                error.to_string().contains(original_cause),
                "unexpected fixture refusal: {error}"
            );
            let (exit, diagnostic) = crate::classify_failure(crate::CommandKind::Authoring, &error);
            assert_eq!(exit, 1);
            assert_eq!(
                diagnostic["code"],
                format!("casework.provider-pair.{cause}")
            );
            assert_eq!(diagnostic["path"], pointer);
            assert!(diagnostic["message"].as_str().unwrap().contains(message));
            assert!(diagnostic["suggestedAction"].as_str().unwrap().len() > 20);
            assert!(!diagnostic
                .to_string()
                .contains("incompatible-release-canary"));
            assert!(!project.join("context-providers").exists());
        }
    }
}
