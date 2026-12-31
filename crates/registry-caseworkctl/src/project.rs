// SPDX-License-Identifier: Apache-2.0
use anyhow::{bail, Context, Result};
use registry_casework::{
    open_audit, package_limits, secret_resolver, PostgresStore, RuntimeConfig, PACKAGE_COMMAND,
};
use registry_casework_breg::{BregContextExport, PackageContextExportError, CONTEXT_EXPORT_FORMAT};
use registry_casework_core::{
    CaseworkActsAs, CaseworkProject, ClockPolicy, ConfigLoadError, ReviewContextPolicy,
    ReviewContextProviderPolicy,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::starter::{StarterProduct, AGENT_RULES_FILE};
use registry_platform_config::{
    package::file_destination_available, plan_package, write_package, DeclaredPosture,
    DevelopmentWitness, LoadedRuntimeConfig, Posture, PostureReport, SecretResolver,
};
use registry_platform_yaml::{
    Decoded, Diagnostic, Document, Expect, Reader, Report, Severity, Source,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read as _, Write as _},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub(crate) const LOCAL_PACKAGE_DIRECTORY: &str = ".casework/package";
const MAXIMUM_HOLIDAY_SET_FILES: usize = 1024;

#[derive(Debug)]
pub(crate) enum ProjectRefusal {
    /// With what to do instead when the destination holds a service.
    DestinationExists(Option<String>),
    OutputExists,
    ScopeClaimUnsupported,
    IssuerRequired(usize),
    UnknownIssuer,
    FixtureInputInvalid,
    ProjectInputPathInvalid,
    ProjectInputOutside,
    PackageInputInvalid,
    ReviewPackageDestination,
    ContextSchemaTooDeep,
    ProviderExportInvalid,
    ProviderNamespaceMismatch,
    ProviderContractMismatch,
}

impl std::fmt::Display for ProjectRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DestinationExists(note) => {
                formatter.write_str("destination already exists; init never overwrites a project")?;
                note.iter().try_for_each(|note| write!(formatter, "; {note}"))
            }
            Self::OutputExists => {
                formatter.write_str("output already exists; generate never overwrites a file")
            }
            Self::ScopeClaimUnsupported => formatter.write_str(
                "the issuer entry's scopeClaim under authentication.oidc.issuers is not `scope`, which hosted generation does not support yet; omit it or set it to `scope`",
            ),
            Self::IssuerRequired(count) => write!(
                formatter,
                "authentication.oidc.issuers declares {count} issuers, and the facts describe one. Pass --issuer with the id of the issuer to describe"
            ),
            Self::UnknownIssuer => formatter.write_str(
                "authentication.oidc.issuers declares no issuer with the id given to --issuer. Name one of the issuer ids under authentication.oidc.issuers",
            ),
            Self::FixtureInputInvalid => {
                formatter.write_str("fixture input must be a regular file")
            }
            Self::ProjectInputPathInvalid => {
                formatter.write_str("input must be a normalized relative project path")
            }
            Self::ProjectInputOutside => formatter.write_str("input leaves the project"),
            Self::PackageInputInvalid => {
                formatter.write_str("input must be a regular file of at most one MiB")
            }
            Self::ReviewPackageDestination => {
                formatter.write_str("the provider description destination is occupied or shared")
            }
            Self::ContextSchemaTooDeep => {
                formatter.write_str("context schema type nesting exceeds 16")
            }
            Self::ProviderExportInvalid => {
                formatter.write_str("provider export must be a valid native JSON context description. Run `caseworkctl provider pair --apply` to regenerate it")
            }
            Self::ProviderNamespaceMismatch => {
                formatter.write_str("provider export namespace differs from its compiled binding")
            }
            Self::ProviderContractMismatch => {
                formatter.write_str("provider export context contract differs from the compiled policy")
            }
        }
    }
}

impl std::error::Error for ProjectRefusal {}
pub(super) const STANDALONE_YAML: &str = r#"# yaml-language-server: $schema=.casework/schemas/project.schema.json
apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project:
  id: standalone-decision
  version: "1"
accessProfiles:
  staff:
    principalClaim: sub
    requiredScopes: [casework:staff]
    actsAs: staff
  supervisor:
    principalClaim: sub
    requiredScopes: [casework:supervisor]
    actsAs: supervisor
  administrator:
    principalClaim: sub
    requiredScopes: [casework:admin]
    actsAs: administrator
  requester:
    principalClaim: sub
    requiredScopes: [casework:request]
    actsAs: requester
queues:
  decisions:
    label: Decisions awaiting review
reviewPolicies:
  decision:
    version: "1"
    purpose: answer
    context:
      mode: submitted
    stages:
      - id: answer
        queue: decisions
        decidingProfiles: [staff]
        excludeInitiator: false
        requiredApprovals: 1
    retention:
      terminalRetentionDays: 90
      accountabilityRetentionDays: 365
    displaySchema:
      type: object
      additionalProperties: false
      required: [summary, reference]
      properties:
        summary:
          type: string
          maxLength: 160
        reference:
          type: string
          maxLength: 120
    outcomes:
      confirmed:
        label: Confirm
        settlement: answered
        reasonRequired: false
        publicReason: optional
      rejected:
        label: Return for correction
        settlement: answered
        reasonRequired: true
        publicReason: required
trustedProducers:
  requester:
    profile: requester
    issuer: https://identity.casework.example.test
    subject: b75315b2-5854-70f3-8867-511dd771a6da
    sourceNamespaces: [standalone]
    reviewPolicies: [decision]
    retention:
      receiptRetentionDays: 30
"#;

const STANDALONE_FIXTURE: &str = r#"# yaml-language-server: $schema=../.casework/schemas/fixture.schema.json
apiVersion: id.registrystack.org/formats/casework/fixture/v1
kind: CaseworkFixture
id: standalone-decision-offline
review:
  policy: decision
  display:
    summary: Confirm the prepared synthetic batch
    reference: synthetic-batch-0042
expect:
  queue: decisions
  outcomes: [confirmed, rejected]
"#;

const STARTER: StarterProduct = StarterProduct {
    tool: "caseworkctl",
    name: "Registry Casework",
    manifest: "casework.yaml",
    page: "configure/casework.md",
    check: "caseworkctl check .",
};

pub(super) fn init(project: &Path, template: &str) -> Result<Value> {
    init_with_deadline(project, template, None)
}

/// Create a project, with the working-day deadline that its author chose.
pub(super) fn init_with_deadline(
    project: &Path,
    template: &str,
    deadline: Option<&crate::deadline::Deadline>,
) -> Result<Value> {
    if !crate::templates::TEMPLATE_NAMES.contains(&template) {
        bail!("unknown template; use caseworkctl init --help to list available templates");
    }
    if project.exists() {
        return Err(
            ProjectRefusal::DestinationExists(STARTER.join_existing_service(project)).into(),
        );
    }
    let parent = project
        .parent()
        .context("project destination has no parent")?;
    fs::create_dir_all(parent)?;
    let stage = crate::trusted_tempdir_in(parent)?;
    fs::create_dir_all(stage.path().join("fixtures"))?;
    // Init owns this fresh staging directory and creates .casework owner-only.
    {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(stage.path().join(".casework"))?;
    }
    fs::create_dir_all(stage.path().join(".casework/schemas"))?;
    fs::create_dir_all(stage.path().join(".vscode"))?;
    let canonical_review = template == "canonical-review";
    let approval_pattern = crate::templates::PATTERN_NAMES.contains(&template);
    let approval_yaml = if approval_pattern {
        Some(format!(
            "# yaml-language-server: $schema=.casework/schemas/project.schema.json\n{}",
            serde_norway::to_string(&crate::templates::approval_project(template)?)?
        ))
    } else {
        None
    };
    fs::write(
        stage.path().join("casework.yaml"),
        if let Some(yaml) = approval_yaml.as_deref() {
            yaml
        } else if canonical_review {
            include_str!("../../../products/casework/examples/canonical-review/casework.yaml")
        } else {
            STANDALONE_YAML
        },
    )?;
    if let Some(deadline) = deadline {
        deadline.write(stage.path())?;
    }
    if canonical_review {
        fs::create_dir_all(stage.path().join("schemas"))?;
        fs::write(
            stage.path().join("schemas/correct-address.schema.json"),
            include_bytes!(
                "../../../products/casework/examples/canonical-review/schemas/correct-address.schema.json"
            ),
        )?;
        fs::write(
            stage.path().join("README.md"),
            include_bytes!("../../../products/casework/examples/canonical-review/README.md"),
        )?;
        fs::write(
            stage.path().join("approve-task.sh"),
            include_bytes!("../../../products/casework/examples/canonical-review/approve-task.sh"),
        )?;
    }
    if approval_pattern {
        fs::write(
            stage.path().join("fixtures/approval.yaml"),
            format!(
                "# yaml-language-server: $schema=../.casework/schemas/fixture.schema.json\n{}",
                serde_norway::to_string(&crate::templates::approval_fixture(template)?)?
            ),
        )?;
    } else {
        fs::write(
            stage.path().join("fixtures/standalone-decision.yaml"),
            STANDALONE_FIXTURE,
        )?;
    }
    let absolute = std::path::absolute(project)?;
    let runtime = json!({"apiVersion":"id.registrystack.org/formats/casework/runtime/v1","kind":"CaseworkRuntimeConfig",
        "identity":{"databaseId":"casework-example"},"package":{"root":absolute.join(LOCAL_PACKAGE_DIRECTORY)},
        "listener":{"bind":"127.0.0.1:8100","tlsTermination":"loopback-plaintext","networkExposure":"private-address"},
        "secretProviders":{"file":{"root":absolute.join("secrets")}},
        "database":{"runtimeUrlRef":"secret:file/runtime-database-url","migrationUrlRef":"secret:file/migration-database-url"},
        "authentication":{"oidc":{"issuers":{"main":{"issuer":"https://identity.example.test","audience":"urn:example:casework","allowedClients":["casework-client"]}}}},
        "audit":{"path":absolute.join("state/audit.ndjson"),"hashKeyRef":"secret:file/casework-audit-key", "retentionDays": 90},"contextProviders":{}});
    let runtime_path = stage.path().join("runtime.example.yaml");
    write!(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&runtime_path)?,
        "# yaml-language-server: $schema=.casework/schemas/runtime.schema.json\n{}",
        serde_norway::to_string(&runtime)?
    )?;
    if canonical_review {
        fs::write(
            &runtime_path,
            format!(
                "# yaml-language-server: $schema=.casework/schemas/runtime.schema.json\n{}",
                include_str!(
                    "../../../products/casework/examples/canonical-review/runtime.example.yaml"
                )
            ),
        )?;
    }
    for (name, content) in [
        (
            "project.schema.json",
            include_str!("../../../products/casework/generated/project/project.schema.json"),
        ),
        (
            "runtime.schema.json",
            include_str!("../../../products/casework/generated/runtime/runtime.schema.json"),
        ),
        (
            "fixture.schema.json",
            include_str!("../../../products/casework/generated/fixture/fixture.schema.json"),
        ),
    ] {
        fs::write(stage.path().join(".casework/schemas").join(name), content)?;
    }
    fs::write(
        stage.path().join(".vscode/settings.json"),
        serde_json::to_vec_pretty(
            &json!({"yaml.schemas":{"./.casework/schemas/project.schema.json":"casework.yaml","./.casework/schemas/runtime.schema.json":"runtime.example.yaml","./.casework/schemas/fixture.schema.json":"fixtures/*.yaml"}}),
        )?,
    )?;
    fs::write(stage.path().join(AGENT_RULES_FILE), STARTER.agent_rules())?;
    // The logical HTTPS issuer matches the standalone requester binding.
    write_development_plan(stage.path(), "https://identity.casework.example.test")?;
    fs::rename(stage.path(), project)?;
    let mut next = if canonical_review {
        "Run caseworkctl check, then pair the BReg provider and configure source transport. Run rstack dev start with the generated dev.yaml."
    } else {
        "Run caseworkctl check, test and types. Run rstack dev start with the generated dev.yaml."
    }
    .to_owned();
    if deadline.is_some() {
        next = format!("{next} {}", crate::deadline::NEXT);
    }
    if let Some(note) = STARTER.join_parent_service(project) {
        next = format!("{next} {note}.");
    }
    Ok(json!({"ok":true,"command":"init","created":project,"template":template,"next":next}))
}

/// Write the files that run this project alone, for the people and the
/// producer its policy names.
pub(crate) fn write_development_plan(project: &Path, issuer: &str) -> Result<()> {
    let policy = load_and_check_policy(project)?;
    let (service, plan, journeys) = development_plan(&policy, issuer)?;
    for (relative, content) in [
        ("service.yaml", service),
        ("dev.yaml", plan),
        ("dev-journeys.yaml", journeys),
    ] {
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(project.join(relative))?
            .write_all(content.as_bytes())?;
    }
    Ok(())
}

fn development_plan(project: &CaseworkProject, issuer: &str) -> Result<(String, String, String)> {
    let staff = project
        .access_profiles
        .iter()
        .find(|profile| profile.acts_as == CaseworkActsAs::Staff)
        .context("the template needs a staff profile for the development journey")?;
    let mut people = BTreeMap::new();
    let mut roles = BTreeMap::new();
    for profile in &project.access_profiles {
        let producer = project
            .trusted_producers
            .iter()
            .find(|producer| producer.profile == profile.id);
        let subject = producer.map_or(profile.id.as_str(), |producer| producer.subject.as_str());
        let requester = profile.acts_as == CaseworkActsAs::Requester;
        roles.insert(
            profile.id.clone(),
            json!({
                "actorKind": if requester { "service" } else { "human" },
                "accessProfiles": {"casework": [profile.id]},
            }),
        );
        let person = json!({
            "subject": subject,
            "client": profile.id,
            "roles": [profile.id],
        });
        people.insert(profile.id.clone(), person);
    }
    let service = serde_norway::to_string(&json!({
        "apiVersion": registry_platform_config::service_roles::API_VERSION,
        "kind": registry_platform_config::service_roles::KIND,
        "products": {"casework": {"path": "."}},
        "roles": roles,
    }))?;
    let plan = serde_norway::to_string(&json!({
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "issuer": issuer,
        "audiences": {"casework": "urn:example:casework"},
        "people": people,
        "journeyFile": "dev-journeys.yaml",
    }))?;
    let journeys = serde_norway::to_string(&json!({
        "journeys": [{"id": "read-starter", "steps": [{
            "id": "list-policies", "product": "casework", "as": staff.id,
            "method": "GET", "path": "/v1/review-policies", "expect": {"status": 200},
        }]}],
    }))?;
    Ok((
        format!("# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/service/service.v1alpha1.schema.json\n{service}"),
        format!("# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/dev/dev.v1alpha1.schema.json\n{plan}"),
        format!("# yaml-language-server: $schema=https://id.registrystack.org/schemas/rstack/journeys/journeys.v1alpha1.schema.json\napiVersion: id.registrystack.org/formats/rstack/journeys/v1alpha1\nkind: RStackJourneys\n{journeys}"),
    ))
}

pub(crate) fn read_project(project: &Path) -> Result<Decoded<CaseworkProject>> {
    let path = project.join("casework.yaml");
    let bytes = fs::read(&path).map_err(ConfigLoadError::Read)?;
    Ok(CaseworkProject::read(&path.display().to_string(), &bytes)
        .map_err(ConfigLoadError::Refused)?)
}
pub(crate) fn load_and_check_policy(project: &Path) -> Result<CaseworkProject> {
    Ok(CaseworkProject::load(project.join("casework.yaml"))?)
}
pub(super) fn check(project: &Path, production: bool, deny_warnings: bool) -> Result<Value> {
    check_impl(project, production, deny_warnings, false)
}

/// The check an author runs. It also asks for each decision that the file
/// leaves to a default. Packaging and the other commands use the effective
/// policy and do not refuse such a file.
pub(super) fn check_authored(project: &Path, production: bool) -> Result<Value> {
    check_impl(project, production, false, true)
}

pub(super) fn check_with_acceptances(
    project: &Path,
    production: bool,
    deny_warnings: bool,
) -> Result<Value> {
    finish_check_with_acceptances(project, deny_warnings, check_authored(project, production))
}

fn finish_check_with_acceptances(
    project: &Path,
    deny_warnings: bool,
    checked: Result<Value>,
) -> Result<Value> {
    let (mut report, mut checked) = match checked {
        Ok(checked) => {
            let mut report = Report::new(serde_json::from_value(checked["diagnostics"].clone())?);
            if let Some(files) = checked["filesChecked"]
                .as_u64()
                .and_then(|files| usize::try_from(files).ok())
            {
                report.set_files_checked(files);
            }
            (report, Some(checked))
        }
        Err(error) => match crate::configuration_report(&error) {
            Some(report) => (report.clone(), None),
            None => return Err(error),
        },
    };
    registry_platform_config::apply_check_acceptances(project, &mut report);
    if report.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(report.diagnostics()))
    {
        return Err(report.into());
    }
    let mut checked = checked
        .take()
        .expect("an error-free project has a check report");
    checked["diagnostics"] = report.to_json_value();
    if let Some(files) = report.files_checked() {
        checked["filesChecked"] = json!(files);
    }
    Ok(checked)
}

fn check_impl(
    project: &Path,
    production: bool,
    deny_warnings: bool,
    authored: bool,
) -> Result<Value> {
    let decoded = read_project(project)?;
    let policy = decoded.value;
    let mut diagnostics = decoded.document.warnings();
    if authored {
        for warning in undeclared_initiator_exclusions(&decoded.document, &policy) {
            diagnostics.push(warning);
        }
    }
    check_served_capabilities(project, &policy)?;
    let policy_bytes = read_package_input(&project.join("casework.yaml"))?;
    let mut files_checked =
        registry_casework_core::CaseworkProject::schema_references("casework.yaml", &policy_bytes)?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
    check_holiday_sets(project, &mut files_checked, &mut diagnostics)?;
    if production {
        for provider in &policy.context_providers {
            if provider.description.is_none() {
                let provider_path = format!("/contextProviders/{}", provider.id);
                let message = format!(
                    "Context provider `{}` has no paired producer description, so its production package input closure is incomplete.",
                    provider.id
                );
                let action = format!(
                    "Run `caseworkctl provider pair` for `{}`, then retry the production check.",
                    provider.id
                );
                let mut diagnostic = decoded.document.diagnostic_at_key(
                    Severity::Error,
                    "casework.context-provider.missing-description",
                    &provider_path,
                    &message,
                    &action,
                );
                diagnostic.path.push_str("/description");
                diagnostics.push(diagnostic);
            }
        }
    }
    if diagnostics.has_errors()
        || (deny_warnings
            && registry_platform_config::has_denied_warnings(diagnostics.diagnostics()))
    {
        return Err(diagnostics.into());
    }
    let late_check = (|| -> Result<Vec<_>> {
        let bindings = policy
            .review_policies
            .iter()
            .map(|p| p.compile(&policy).map(|c| c.identity))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for provider in &policy.context_providers {
            if let Some(description) = &provider.description {
                files_checked.insert(description.clone());
                let export = read_context_export(project, description)?;
                check_provider_export(&policy, provider, &export)?;
            }
        }
        if production {
            for input in registry_casework::package_inputs(&policy, &policy_bytes)? {
                read_package_input(&project_input_path(project, &input)?)?;
                if input != registry_casework::POLICY_FILE {
                    files_checked.insert(input);
                }
            }
        }
        Ok(bindings)
    })();
    let bindings = match late_check {
        Ok(bindings) => bindings,
        Err(error) => return finish_late_check_error(diagnostics, files_checked.len() + 1, error),
    };
    Ok(
        json!({"ok":true,"command":"check","status":"complete","project":project,"policyBindings":bindings,"filesChecked":files_checked.len()+1,"diagnostics":diagnostics.diagnostics(),"networkAccess":false,"databaseAccess":false}),
    )
}

/// The stages that leave out `excludeInitiator`. Omission lets the person who
/// asked for a review decide it, and the typed policy reads it as an explicit
/// `false`, so only the document shows that nobody chose it. A producer that
/// names no initiator is no exception: Casework then cannot tell whether the
/// reviewer is the person who asked.
fn undeclared_initiator_exclusions(
    document: &Document,
    policy: &CaseworkProject,
) -> Vec<Diagnostic> {
    let mut warnings = Vec::new();
    for review in &policy.review_policies {
        // Excluding the initiator needs a trusted initiator on every producer
        // of the policy, so the remedy names it where one is missing.
        let initiators_are_trusted = policy
            .trusted_producers
            .iter()
            .filter(|producer| producer.review_policies.contains(&review.id))
            .all(|producer| {
                producer.trusted_initiator_issuer.is_some()
                    && producer.trusted_initiator_principal_claim.is_some()
            });
        let action = if initiators_are_trusted {
            "Write excludeInitiator: true to stop that person from deciding, or excludeInitiator: false when that is intended."
        } else {
            "Write excludeInitiator: false when that is intended. To stop that person from deciding, write excludeInitiator: true and set trustedInitiatorIssuer and trustedInitiatorPrincipalClaim on every trusted producer that submits this policy."
        };
        for (index, stage) in review.stages.iter().enumerate() {
            let stage_at = format!(
                "/reviewPolicies/{}/stages/{index}",
                registry_platform_yaml::escape_pointer_segment(&review.id)
            );
            let key_at = format!("{stage_at}/excludeInitiator");
            if document.span_of(&key_at).is_some() {
                continue;
            }
            let mut warning = document.diagnostic_at_value(
                Severity::Warning,
                "casework.review-policy.undeclared-initiator-exclusion",
                &stage_at,
                &format!(
                    "stage \"{}\" does not set excludeInitiator, so a person who asked for the review and holds a deciding profile can decide it at this stage",
                    stage.id
                ),
                action,
            );
            warning.path = key_at;
            warnings.push(warning);
        }
    }
    warnings
}

/// Retain diagnostics already found by an offline check when a later authored
/// input is refused. Operational failures keep their original error chain.
fn finish_late_check_error(
    mut diagnostics: Report,
    files_checked: usize,
    error: anyhow::Error,
) -> Result<Value> {
    let (exit, fallback) = crate::classify_failure(crate::CommandKind::Authoring, &error);
    if exit != crate::DOMAIN_REFUSAL_EXIT {
        return Err(error);
    }
    if let Some(refused) = crate::configuration_report(&error) {
        for diagnostic in refused.diagnostics() {
            if !diagnostics.diagnostics().contains(diagnostic) {
                diagnostics.push(diagnostic.clone());
            }
        }
    } else {
        let diagnostic = serde_json::from_value(fallback)
            .expect("the failure classifier returns one diagnostic");
        diagnostics.push(diagnostic);
    }
    diagnostics.set_files_checked(files_checked);
    Err(diagnostics.into())
}

/// Refuses a project that needs a review-context capability its source does
/// not serve. Every context provider the runtime builds is a BReg provider,
/// so the BReg adapter decides which capabilities are served.
fn check_served_capabilities(project: &Path, policy: &CaseworkProject) -> Result<()> {
    let findings: Vec<_> = policy
        .context_providers
        .iter()
        .flat_map(|provider| registry_casework_breg::unserved_capabilities(policy, provider))
        .collect();
    if findings.is_empty() {
        return Ok(());
    }
    let document = read_project(project)?.document;
    Err(registry_casework_core::findings_report(&document, &findings).into())
}

fn check_holiday_sets(
    project: &Path,
    files_checked: &mut std::collections::BTreeSet<String>,
    diagnostics: &mut Report,
) -> Result<()> {
    let directory = project.join("holiday-sets");
    let directory_shown = directory.display().to_string();
    let metadata = match fs::metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && fs::symlink_metadata(&directory).is_err() =>
        {
            return Ok(());
        }
        Err(_) => {
            diagnostics.push(unreadable_holiday_input(&directory_shown));
            return Ok(());
        }
    };
    if !metadata.file_type().is_dir() {
        diagnostics.push(holiday_file_diagnostic(
            Severity::Error,
            "casework.project.not-a-directory",
            &directory_shown,
            "holiday-sets/ is not a directory, so caseworkctl cannot read its authored holiday sets",
            "Replace the file with a directory holding the holiday-set YAML files.",
        ));
        return Ok(());
    }
    let mut paths = Vec::new();
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(_) => {
            diagnostics.push(unreadable_holiday_input(&directory_shown));
            return Ok(());
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                diagnostics.push(unreadable_holiday_input(&directory_shown));
                return Ok(());
            }
        };
        let path = entry.path();
        let shown = path.display().to_string();
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                diagnostics.push(unreadable_holiday_input(&shown));
                continue;
            }
        };
        if metadata.is_dir() {
            diagnostics.push(holiday_file_diagnostic(
                Severity::Warning,
                "casework.project.unread-directory",
                &shown,
                "caseworkctl reads holiday-set files only directly under holiday-sets/, so nothing in this directory is read",
                "Move the holiday-set files up into holiday-sets/, or move this directory out of holiday-sets/.",
            ));
            continue;
        }
        if !is_yaml_path(&path) {
            continue;
        }
        paths.push((path, metadata));
        if paths.len() > MAXIMUM_HOLIDAY_SET_FILES {
            diagnostics.push(holiday_file_diagnostic(
                Severity::Error,
                "casework.project.too-many-files",
                &directory_shown,
                format!("holiday-sets/ holds more than the {MAXIMUM_HOLIDAY_SET_FILES} YAML files caseworkctl reads, so none of them was read"),
                format!("Remove YAML files from holiday-sets/ until no more than {MAXIMUM_HOLIDAY_SET_FILES} remain."),
            ));
            return Ok(());
        }
    }
    paths.sort_by(|left, right| left.0.cmp(&right.0));
    for (path, metadata) in paths {
        let shown = path.display().to_string();
        if !metadata.file_type().is_file() {
            diagnostics.push(holiday_file_diagnostic(
                Severity::Error,
                "casework.project.not-a-regular-file",
                &shown,
                "this holiday-set path is not a regular file",
                "Replace the special file with a regular YAML file holding the holiday set.",
            ));
            continue;
        }
        let mut bytes = Vec::new();
        let read = fs::File::open(&path).and_then(|file| {
            file.take((registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
        });
        if read.is_err() {
            diagnostics.push(unreadable_holiday_input(&shown));
            continue;
        }
        match registry_casework_core::CaseworkHolidaySet::read(&shown, &bytes) {
            Ok(decoded) => diagnostics.extend(decoded.document.warnings()),
            Err(refused) => diagnostics.extend(refused),
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default();
        files_checked.insert(format!("holiday-sets/{name}"));
    }
    Ok(())
}

fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| matches!(extension, "yaml" | "yml"))
}

fn unreadable_holiday_input(file: &str) -> Diagnostic {
    holiday_file_diagnostic(
        Severity::Error,
        "casework.project.unreadable-file",
        file,
        "caseworkctl cannot read this holiday-set path",
        "Make the path readable by the user running caseworkctl, or remove it.",
    )
}

fn holiday_file_diagnostic(
    severity: Severity,
    code: &str,
    file: &str,
    message: impl Into<String>,
    action: impl Into<String>,
) -> Diagnostic {
    let mut diagnostic = match severity {
        Severity::Error => Diagnostic::error(code, "", message, action),
        _ => Diagnostic::warning(code, "", message, action),
    };
    diagnostic.source = Some(Source {
        file: file.to_owned(),
        line: None,
        column: None,
    });
    diagnostic
}
pub(crate) fn read_context_export(project: &Path, description: &str) -> Result<BregContextExport> {
    let bytes = read_package_input(&project_input_path(project, description)?)?;
    decode_context_export(description, &bytes)
}

pub(crate) fn decode_context_export(description: &str, bytes: &[u8]) -> Result<BregContextExport> {
    let result = BregContextExport::read_current(bytes);
    if matches!(&result, Err(PackageContextExportError::RetiredVersion)) {
        // Keep the positioned replacement guidance for recognized retired JSON envelopes.
        Reader::new(description)
            .decode::<BregContextExport>(bytes, &Expect::one(&CONTEXT_EXPORT_FORMAT))?;
    }
    result.map_err(|_| ProjectRefusal::ProviderExportInvalid.into())
}

pub(crate) fn check_provider_export(
    policy: &CaseworkProject,
    provider: &ReviewContextProviderPolicy,
    export: &BregContextExport,
) -> Result<()> {
    if export.source_namespace != provider.source_namespace {
        return Err(ProjectRefusal::ProviderNamespaceMismatch.into());
    }
    for review in &policy.review_policies {
        if let ReviewContextPolicy::CurrentSource {
            provider: id,
            contract,
        } = &review.context
        {
            if id == &provider.id && contract != &export.contract {
                return Err(ProjectRefusal::ProviderContractMismatch.into());
            }
        }
    }
    Ok(())
}

pub(super) fn explain(project: &Path) -> Result<Value> {
    check(project, false, false)?;
    let policy = load_and_check_policy(project)?;
    let reviews = policy.review_policies.iter().map(|review| {
        let compiled = review.compile(&policy)?;
        let used_queues = review
            .stages
            .iter()
            .map(|stage| stage.queue.clone())
            .chain(review.routing.iter().map(|rule| rule.queue.clone()))
            .chain(compiled.dependencies.clocks.iter().flat_map(|clock| match clock {
                ClockPolicy::Stage { steps, .. } => steps
                    .iter()
                    .map(|step| step.action.reassign.queue.clone())
                    .collect::<Vec<_>>(),
                ClockPolicy::Subject { .. } => Vec::new(),
            }))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let deciding_profiles = review
            .stages
            .iter()
            .flat_map(|stage| stage.deciding_profiles.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let eligible_deciding_profiles = policy
            .access_profiles
            .iter()
            .filter(|profile| matches!(profile.acts_as, CaseworkActsAs::Staff | CaseworkActsAs::Supervisor))
            .map(|profile| profile.id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let custody = match review.context {
            ReviewContextPolicy::Submitted => "admitted bounded snapshot",
            ReviewContextPolicy::CurrentSource { .. } => "fresh human caller read; source values are ephemeral",
        };
        let mut explanation = json!({
            "binding": compiled.identity,
            "label": review.label,
            "purpose": review.purpose,
            "context": review.context,
            "contextCustody": custody,
            "requiredAnswers": review.required_answers,
            "displaySchema": review.display_schema,
            "resultSchema": review.result_schema,
            "stages": review.stages.iter().map(|stage| {
                crate::report::ExplainStage::effective(stage, &review.outcomes)
            }).collect::<Vec<_>>(),
            "outcomes": review.outcomes,
            "routing": review.routing,
            "routingFields": review.routing_fields(),
            "usedQueues": used_queues,
            "decidingProfiles": deciding_profiles,
            "eligibleDecidingProfiles": eligible_deciding_profiles,
            "dependencyScope": "whole-project access profiles, queues, teams and inbox; policy-referenced clocks, calendars, context provider, task templates and trusted producers",
            "clocks": review.clocks,
            "dependencies": compiled.dependencies,
            "retention": review.retention,
            "resubmission": crate::report::ExplainResubmission::of(review),
            "recovery": ["request idempotency receipt", "revision-fenced decision receipt", "authenticated result fetch and resumable feed"],
            "refusals": ["untrusted producer", "policy binding mismatch", "concealed source", "changed subject or contract", "stale task revision", "ineligible reviewer"],
        });
        if !review.answer_roles.is_empty() {
            explanation["answerRoles"] = json!(review.answer_roles);
        }
        Ok(explanation)
    }).collect::<std::result::Result<Vec<Value>,registry_casework_core::ReviewPolicyError>>()?;
    let mut access_profiles = policy
        .access_profiles
        .iter()
        .map(|profile| crate::report::ExplainAccessProfile {
            id: profile.id.clone(),
            principal_claim: profile.principal_claim.clone(),
        })
        .collect::<Vec<_>>();
    access_profiles.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(
        json!({"ok":true,"command":"explain","project":policy.project,"accessProfiles":access_profiles,"reviewPolicies":reviews,"contextProviders":policy.context_providers,"clocks":policy.clocks,"calendars":policy.calendars,"trustedProducers":policy.trusted_producers,"staffing":{"next":"due ordered eligible visible tasks","holdings":"claimed or assigned tasks under current visibility","caseload":"atomic preview and revision-fenced apply","routing":"once per task or stage from compiled minimized fields","clockRecompute":"pinned policy closure"},"authority":"producer, human reviewer and downstream executor authenticate independently"}),
    )
}
pub(super) fn test(project: &Path, deny_warnings: bool) -> Result<Value> {
    test_with_fixtures(project, deny_warnings, &mut Vec::new())
}

// A refusal carries only diagnostics in JSON. Keep the evaluated paths for
// JUnit so passing files beside a refused fixture are still reported.
pub(super) fn test_with_fixtures(
    project: &Path,
    deny_warnings: bool,
    checked: &mut Vec<PathBuf>,
) -> Result<Value> {
    use std::io::Read as _;
    let project_check = check(project, false, deny_warnings)?;
    let policy = load_and_check_policy(project)?;
    let mut diagnostics = Report::new(serde_json::from_value(
        project_check["diagnostics"].clone(),
    )?);
    let fixtures = project.join("fixtures");
    if fixtures.is_dir() {
        let mut paths = fs::read_dir(fixtures)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.sort();
        for path in paths {
            if !path.is_file() {
                continue;
            }
            // The shared reader owns the one-MiB boundary and positioned
            // format diagnostics, including empty and oversized fixtures.
            if !fs::symlink_metadata(&path)?.file_type().is_file() {
                return Err(ProjectRefusal::FixtureInputInvalid.into());
            }
            let mut bytes = Vec::new();
            fs::File::open(&path)?
                .take((registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            match registry_casework_core::CaseworkFixture::read_against(
                &path.display().to_string(),
                &bytes,
                &policy,
            ) {
                Ok(decoded) => diagnostics.extend(decoded.document.warnings()),
                Err(refused) => diagnostics.extend(refused),
            }
            checked.push(path);
        }
    }
    if diagnostics.has_errors()
        || (deny_warnings
            && registry_platform_config::has_denied_warnings(diagnostics.diagnostics()))
    {
        return Err(diagnostics.into());
    }
    Ok(
        json!({"ok":true,"command":"test","fixtures":checked,"diagnostics":diagnostics.diagnostics(),"proofBoundary":"offline-synthetic","productionClosure":false,"networkAccess":false,"databaseAccess":false}),
    )
}

pub(crate) fn project_input_path(project: &Path, relative: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    if relative.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(ProjectRefusal::ProjectInputPathInvalid.into());
    }
    let root = fs::canonicalize(project)?;
    let candidate = fs::canonicalize(root.join(path))?;
    if !candidate.starts_with(&root) {
        return Err(ProjectRefusal::ProjectInputOutside.into());
    }
    Ok(candidate)
}
pub(crate) fn read_package_input(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > package_limits().max_file_bytes {
        return Err(ProjectRefusal::PackageInputInvalid.into());
    }
    Ok(fs::read(path)?)
}
pub(crate) fn package_contents(project: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    check(project, true, true)?;
    let policy_file = project.join(registry_casework::POLICY_FILE);
    let policy_bytes = read_package_input(&policy_file)?;
    let policy = CaseworkProject::read(&policy_file.display().to_string(), &policy_bytes)?.value;
    let inputs = capture_package_inputs(project, &policy, policy_bytes, &[])?;
    check_package_exports(&policy, &inputs, &[])?;
    Ok(inputs)
}

fn capture_package_inputs(
    project: &Path,
    policy: &CaseworkProject,
    policy_bytes: Vec<u8>,
    pending_descriptions: &[&str],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let paths = registry_casework::package_inputs(policy, &policy_bytes)?;
    let mut inputs = BTreeMap::from([(registry_casework::POLICY_FILE.to_owned(), policy_bytes)]);
    for path in paths {
        if path == registry_casework::POLICY_FILE {
            continue;
        }
        // Reserve the destination in the package closure until native pairing supplies it.
        let bytes = if pending_descriptions.contains(&path.as_str()) {
            Vec::new()
        } else {
            read_package_input(&project_input_path(project, &path)?)?
        };
        inputs.insert(path, bytes);
    }
    Ok(inputs)
}

fn check_package_exports(
    policy: &CaseworkProject,
    inputs: &BTreeMap<String, Vec<u8>>,
    pending_descriptions: &[&str],
) -> Result<()> {
    for provider in &policy.context_providers {
        if let Some(description) = &provider.description {
            if pending_descriptions.contains(&description.as_str()) {
                continue;
            }
            let bytes = inputs
                .get(description)
                .ok_or(ProjectRefusal::PackageInputInvalid)?;
            let export = decode_context_export(description, bytes)?;
            check_provider_export(policy, provider, &export)?;
        }
    }
    Ok(())
}

/// Plan the Casework side of a review package before native pairing. A pinned
/// display schema gives the exact export size. Pairing itself still imports
/// from the verified producer package.
/// Every provider the caller will pair is projected, so that the check answers
/// for the package that holds all of them.
pub(super) fn check_review_package(project: &Path, ids: &[impl AsRef<str>]) -> Result<Value> {
    let refused = || -> anyhow::Error {
        Report::new(vec![Diagnostic::error(
            "caseworkctl.refused",
            "runtime",
            "The prospective Casework package inputs cannot be packaged.",
            "Correct the Casework package inputs and resolve authoring warnings, then retry.",
        )])
        .into()
    };
    let report = check(project, false, true).map_err(|error| {
        // A warnings-only package refusal still needs an error diagnostic
        // for the runner to recognize the owner report as a domain refusal.
        if crate::configuration_report(&error).is_some_and(|report| !report.has_errors()) {
            refused()
        } else {
            error
        }
    })?;
    let policy_file = project.join(registry_casework::POLICY_FILE);
    let original = read_package_input(&policy_file)?;
    let name = policy_file.display().to_string();
    let mut projected = CaseworkProject::read(&name, &original)?;
    let document = projected.document.to_json_value();
    let schemas = CaseworkProject::schema_references(&name, &original)?;
    let mut bytes = original;
    let mut selected = Vec::new();
    for id in ids {
        let id = id.as_ref();
        let provider = projected
            .value
            .context_providers
            .iter()
            .find(|provider| provider.id == id)
            .ok_or(crate::provider_pair::PairingFailure::ProviderNotDeclared)?;
        let relative = crate::provider_pair::pairing_description(provider)?;
        // The projected export is its own package input. A display schema at
        // this destination would be overwritten by the producer export envelope.
        if schemas
            .iter()
            .any(|path| Path::new(path) == Path::new(&relative))
        {
            return Err(ProjectRefusal::ReviewPackageDestination.into());
        }
        let declared = provider.description.is_some();
        let namespace = provider.source_namespace.clone();
        if !declared {
            bytes = crate::provider_pair::policy_with_description(
                projected.document.to_json_value(),
                &bytes,
                id,
                &relative,
            )?;
            projected = CaseworkProject::read(&name, &bytes)?;
            let warnings = projected.document.warnings();
            if registry_platform_config::has_denied_warnings(warnings.diagnostics()) {
                return Err(refused());
            }
        }
        selected.push((id, relative, declared, namespace));
    }
    let policy = projected.value;
    let pin = |id: &str| {
        policy
            .review_policies
            .iter()
            .find_map(|review| match &review.context {
                ReviewContextPolicy::CurrentSource { provider, contract } if provider == id => {
                    Some((review, contract))
                }
                _ => None,
            })
    };
    let replacements = selected
        .iter()
        .filter(|(id, _, declared, _)| !declared || pin(id).is_some())
        .map(|(_, relative, ..)| relative.as_str())
        .collect::<Vec<_>>();
    let mut inputs = capture_package_inputs(project, &policy, bytes, &replacements)?;
    for (id, relative, _, namespace) in &selected {
        let Some((review, contract)) = pin(id) else {
            continue;
        };
        let action = review.display_schema["x-registry-review-context"]["actionId"]
            .as_str()
            .ok_or_else(refused)?;
        let authored_schema = &document["reviewPolicies"][&review.id]["displaySchema"];
        let schema_bytes = if let Some(reference) = authored_schema["$ref"].as_str() {
            inputs.get(reference).ok_or_else(refused)?.clone()
        } else {
            canonicalize_json(authored_schema).map_err(|_| refused())?
        };
        let export =
            crate::provider_pair::context_export(schema_bytes, contract.clone(), namespace, action)
                .map_err(|_may_quote_input| refused())?;
        inputs.insert(
            relative.clone(),
            crate::provider_pair::encode_export(&export)?,
        );
    }
    plan_package(project, &inputs, None, &package_limits(), PACKAGE_COMMAND)
        .map_err(|_| refused())?;
    let pending = selected
        .iter()
        .filter(|(id, _, declared, _)| !declared && pin(id).is_none())
        .map(|(_, relative, ..)| relative.as_str())
        .collect::<Vec<_>>();
    check_package_exports(&policy, &inputs, &pending)?;
    if selected.iter().any(|(_, relative, declared, _)| {
        !file_destination_available(project, Path::new(relative), *declared)
    }) {
        return Err(ProjectRefusal::ReviewPackageDestination.into());
    }
    Ok(report)
}
pub(super) fn package(project: &Path, output: &Path, revision: Option<&str>) -> Result<Value> {
    let inputs = package_contents(project)?;
    let written = write_package(
        output,
        &inputs,
        revision,
        &package_limits(),
        PACKAGE_COMMAND,
    )?;
    Ok(
        json!({"ok":true,"command":"package","output":output,"packageDigest":written.digest(),"revision":written.revision(),"secretsIncluded":false}),
    )
}
pub(super) fn package_dry_run(project: &Path, revision: Option<&str>) -> Result<Value> {
    let inputs = package_contents(project)?;
    let digest = plan_package(
        project,
        &inputs,
        revision,
        &package_limits(),
        PACKAGE_COMMAND,
    )?;
    Ok(
        json!({"ok":true,"command":"package","dryRun":true,"packageDigest":digest,"files":inputs.keys().collect::<Vec<_>>()}),
    )
}
struct ActivationInputs {
    posture: Posture,
    development: Option<DevelopmentWitness>,
    posture_report: PostureReport,
    config: RuntimeConfig,
    runtime_config: PathBuf,
    package: registry_casework::LoadedCaseworkPackage,
    resolver: SecretResolver,
    providers: Vec<std::sync::Arc<dyn registry_casework_core::ReviewContextProvider>>,
    completion_destinations: Vec<String>,
}

impl ActivationInputs {
    fn load(runtime_config: &Path, declared: DeclaredPosture) -> Result<Self> {
        let loaded = load_runtime_config(runtime_config, declared)?;
        let config = loaded.config;
        let runtime_config =
            fs::canonicalize(runtime_config).context("resolving Casework runtime configuration")?;
        let package = config
            .load_package()
            .context("verifying the configured Casework package")?;
        let resolver = secret_resolver(&config, loaded.development.as_ref())
            .context("configuring Casework secret providers")?;
        let providers = registry_casework::build_context_providers(
            &config,
            &package,
            &resolver,
            declared.posture,
        )
        .context("building the Casework context providers")?;
        Ok(Self {
            posture: declared.posture,
            completion_destinations: config.completion_destination_ids(),
            development: loaded.development,
            posture_report: loaded.posture,
            config,
            runtime_config,
            package,
            resolver,
            providers,
        })
    }

    /// What to look at in the runtime file beside the package. The report names
    /// the file, so the path does too.
    fn initiator_issuer_warnings(&self) -> Vec<Diagnostic> {
        self.config
            .initiator_issuer_warnings(self.package.project())
            .into_iter()
            .map(|mut warning| {
                warning.path = format!("runtime.yaml:{}", warning.path);
                warning
            })
            .collect()
    }

    /// Task events captured for a receiver this configuration no longer has,
    /// as warnings. The service holds them and starts, so they refuse nothing.
    async fn blocked_hook_warnings(
        &self,
        store: &PostgresStore,
        active: Option<&registry_casework::Activation>,
        schema_version: Option<i64>,
    ) -> Result<Vec<Diagnostic>> {
        let Some(active) = active else {
            return Ok(Vec::new());
        };
        if schema_version < Some(registry_casework::TASK_HOOK_SCHEMA_VERSION) {
            return Ok(Vec::new());
        }
        let project = self.package.project();
        let hooks = registry_casework::TaskHooks::activate(
            &project.hook_declarations(),
            &self.config.destinations.hooks,
            &self.resolver,
            registry_casework::TaskHookIdentity {
                posture: active.posture,
                database_id: active.database_id.clone(),
                package_digest: active.package_digest.clone(),
                project_id: project.project.id.to_string(),
            },
            store.task_hook_schema().await?,
            self.config.retention.hook_payload_retention(),
        )
        .context("activating the task hook destinations")?;
        Ok(blocked_hook_warnings(
            &hooks.blocked_deliveries(store.clone()).await?,
        ))
    }

    fn provider_refs(&self) -> Vec<&dyn registry_casework_core::ReviewContextProvider> {
        self.providers
            .iter()
            .map(|adapter| adapter.as_ref())
            .collect()
    }

    fn candidate<'a>(
        &'a self,
        providers: &'a [&'a dyn registry_casework_core::ReviewContextProvider],
    ) -> registry_casework::ActivationCandidate<'a> {
        registry_casework::ActivationCandidate {
            posture: self.posture,
            database_id: self.config.database_id(),
            package_digest: self.package.digest(),
            project: self.package.project(),
            providers,
            completion_destinations: &self.completion_destinations,
            document_store: self.config.document_store.is_some(),
        }
    }

    /// The command that applies this package and blocks `blocked` items.
    fn apply_command(&self, blocked: u64) -> ApplyCommand {
        let posture = match self.posture {
            Posture::Development => " --posture development",
            Posture::Production => "",
        };
        ApplyCommand(format!(
            "caseworkctl apply --runtime-config {}{posture} --accept-blocked {blocked}",
            shell_quote(&self.runtime_config.display().to_string())
        ))
    }
}

/// A complete `caseworkctl apply` command. An apply that found more blocked
/// work than it was given to accept carries it as error context.
#[derive(Debug)]
pub(super) struct ApplyCommand(pub(super) String);

impl std::fmt::Display for ApplyCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Quote unless every character is known to be literal to a POSIX shell.
fn shell_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || ['_', '.', '/', ':', '@', '-'].contains(&character)
        });
    if safe {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// One warning per receiver and hook with events held back.
fn blocked_hook_warnings(blocked: &[registry_casework::BlockedDeliveries]) -> Vec<Diagnostic> {
    blocked
        .iter()
        .map(|held| {
            let destination = held.logical_destination_id.as_deref().unwrap_or("unknown");
            Diagnostic::warning(
                "casework.hooks.deliveries-blocked",
                format!("runtime.yaml:/destinations/hooks/{destination}"),
                format!(
                    "{} task event(s) of hook {} were captured for another configuration of destination {destination} and will not be sent.",
                    held.unfinished + held.dead_lettered,
                    held.compiled_delivery_id,
                ),
                "Restore the destination's earlier URL, signing key reference and limits to send them, or let them end with retention.hookPayloadRetentionDays.",
            )
        })
        .collect()
}

/// One warning per group of blocked work, each with its exit. A group that
/// only this runtime configuration blocks has a code of its own, so its count
/// is not mistaken for what the package does.
pub(super) fn blocked_work_warnings(open_work: &registry_casework::OpenWork) -> Vec<Diagnostic> {
    open_work
        .blocked_groups()
        .into_iter()
        .map(|group| {
            let (code, path) = if group.missing_binding {
                (
                    "casework.open-work.context-provider-unbound",
                    "runtime.yaml:/contextProviders",
                )
            } else {
                ("casework.open-work.blocked", "effects.openWork")
            };
            Diagnostic::warning(code, path, group.blocked, group.exit)
        })
        .collect()
}

fn planned_warnings(plan: &registry_casework::ActivationPlan) -> Vec<Diagnostic> {
    plan.effects
        .iter()
        .flat_map(|effects| blocked_work_warnings(&effects.open_work))
        .collect()
}

/// Merge a serialized activation value into a report that already names
/// the command and the runtime configuration.
fn activation_report(mut report: Value, fields: impl serde::Serialize) -> Result<Value> {
    let Value::Object(fields) =
        serde_json::to_value(fields).context("rendering the Casework activation report")?
    else {
        bail!("the Casework activation report is not an object");
    };
    report
        .as_object_mut()
        .expect("activation reports are objects")
        .extend(fields);
    Ok(report)
}

fn single_role_statement(role_mode: Option<registry_casework::RoleMode>) -> Value {
    if role_mode == Some(registry_casework::RoleMode::Single) {
        Value::from(registry_casework::SINGLE_ROLE_STATEMENT)
    } else {
        Value::Null
    }
}

pub(super) fn plan(runtime_config: &Path, declared: DeclaredPosture) -> Result<Value> {
    let inputs = ActivationInputs::load(runtime_config, declared)?;
    let providers = inputs.provider_refs();
    let candidate = inputs.candidate(&providers);
    let store = PostgresStore::connect_runtime(
        &inputs.config.database.as_database_config(),
        &inputs.resolver,
        inputs.development.as_ref(),
    )
    .context("the Casework runtime database configuration is invalid")?;
    let runtime = async_runtime()?;
    let plan = runtime
        .block_on(store.plan_activation(&candidate))
        .context("planning the Casework package activation")?;
    let refused = plan
        .refusals
        .iter()
        .any(|refusal| refusal.code != "casework.activation.already-active");
    let mut report = json!({
        "ok": !refused,
        "command": "plan",
        "runtimeConfig": inputs.runtime_config,
    });
    if refused {
        report["diagnostics"] = serde_json::to_value(&plan.refusals)?;
    } else {
        let mut warnings = planned_warnings(&plan);
        warnings.extend(inputs.initiator_issuer_warnings());
        warnings.extend(runtime.block_on(inputs.blocked_hook_warnings(
            &store,
            plan.active.as_ref(),
            plan.schema_version,
        ))?);
        report["diagnostics"] = serde_json::to_value(warnings)?;
        let blocked = plan
            .effects
            .as_ref()
            .map_or(0, |effects| effects.open_work.blocked());
        if blocked > 0 && plan.changes_pending {
            report["applyCommand"] = inputs.apply_command(blocked).0.into();
        }
    }
    activation_report(report, plan)
}

/// What an operator does after an apply that found the database at the target.
/// Whether the service was restarted since the activation is not known here.
const UNCHANGED_NEXT_STEP: &str = "Restart the service unless you know that it was restarted after this activation finished. Then run `caseworkctl doctor --runtime-config FILE`.";

pub(super) fn apply(
    runtime_config: &Path,
    request: registry_casework::ApplyRequest,
    declared: DeclaredPosture,
) -> Result<Value> {
    let inputs = ActivationInputs::load(runtime_config, declared)?;
    let providers = inputs.provider_refs();
    let candidate = inputs.candidate(&providers);
    let runtime = async_runtime()?;
    // The role the runtime credential connects as decides the role mode;
    // only apply resolves the migration credential.
    let runtime_user = {
        let store = PostgresStore::connect_runtime(
            &inputs.config.database.as_database_config(),
            &inputs.resolver,
            inputs.development.as_ref(),
        )
        .context("the Casework runtime database configuration is invalid")?;
        runtime
            .block_on(store.current_user())
            .context("reading the Casework runtime database role")?
    };
    let store = PostgresStore::connect_migration(
        &inputs.config.database.as_database_config(),
        &inputs.resolver,
        inputs.development.as_ref(),
    )
    .context("the Casework migration database configuration is invalid")?;
    let store = with_operator_audit(
        store,
        &inputs.config,
        &inputs.resolver,
        &runtime,
        declared.posture,
    )?;
    let applied = runtime
        .block_on(store.apply_activation(&runtime_user, &candidate, &request))
        .map_err(|error| {
            let command = match &error {
                registry_casework::ActivationError::OpenWorkBlocked { open_work, .. } => {
                    Some(inputs.apply_command(open_work.blocked()))
                }
                _ => None,
            };
            let error = anyhow::Error::new(error);
            match command {
                Some(command) => error.context(command),
                None => error,
            }
        })
        .context("applying the Casework package")?;
    let role_mode = applied.activation.role_mode;
    let mut warnings = blocked_work_warnings(&applied.effects.open_work);
    warnings.extend(inputs.initiator_issuer_warnings());
    let mut report = json!({
        "ok": true,
        "command": "apply",
        "runtimeConfig": inputs.runtime_config,
        "change": if applied.recorded { "activate" } else { "none" },
        "applied": applied.recorded,
        "diagnostics": warnings,
        "schemaVersionsApplied": applied.schema_versions_applied,
        "effects": applied.effects,
        "singleRoleStatement": single_role_statement(Some(role_mode)),
    });
    if !applied.recorded {
        report["activeActivationId"] = json!(applied.activation.activation_id);
        report["activatedAt"] = json!(applied.activation.applied_at);
        report["nextStep"] = json!(UNCHANGED_NEXT_STEP);
    }
    activation_report(report, applied.activation)
}

/// Cancel one blocked review for a named operator.
pub(super) fn cancel_review(
    runtime_config: &Path,
    request_id: uuid::Uuid,
    operator_reference: &str,
    declared: DeclaredPosture,
) -> Result<Value> {
    let inputs = ActivationInputs::load(runtime_config, declared)?;
    let providers = inputs.provider_refs();
    let runtime = async_runtime()?;
    let store = PostgresStore::connect_migration(
        &inputs.config.database.as_database_config(),
        &inputs.resolver,
        inputs.development.as_ref(),
    )
    .context("the Casework migration database configuration is invalid")?;
    let store = with_operator_audit(
        store,
        &inputs.config,
        &inputs.resolver,
        &runtime,
        declared.posture,
    )?;
    let cancelled = runtime
        .block_on(store.cancel_blocked_review(
            &inputs.candidate(&providers),
            request_id,
            operator_reference,
        ))
        .context("cancelling the blocked review")?;
    activation_report(
        json!({
            "ok": true,
            "command": "review-recovery-cancel-review",
            "runtimeConfig": inputs.runtime_config,
        }),
        cancelled,
    )
}

pub(super) fn status(runtime_config: &Path, declared: DeclaredPosture) -> Result<Value> {
    let loaded = load_runtime_config(runtime_config, declared)?;
    let config = loaded.config;
    let runtime_config =
        fs::canonicalize(runtime_config).context("resolving Casework runtime configuration")?;
    let resolver = secret_resolver(&config, loaded.development.as_ref())
        .context("configuring Casework secret providers")?;
    let store = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        &resolver,
        loaded.development.as_ref(),
    )
    .context("the Casework runtime database configuration is invalid")?;
    let status = async_runtime()?
        .block_on(store.activation_status())
        .context("reading the Casework activation ledger")?;
    let statement = single_role_statement(status.role_mode);
    let diagnostics: Vec<_> = status
        .active
        .iter()
        .filter(|active| active.posture != declared.posture)
        .map(|active| {
            let (message, action) = registry_casework::posture_mismatch(active.posture);
            Diagnostic::warning(
                "platform.activation.posture-mismatch",
                "database",
                message,
                action,
            )
        })
        .collect();
    activation_report(
        json!({
            "ok": true,
            "command": "status",
            "diagnostics": diagnostics,
            "runtimeConfig": runtime_config,
            "singleRoleStatement": statement,
        }),
        status,
    )
}

fn with_operator_audit(
    store: PostgresStore,
    config: &RuntimeConfig,
    resolver: &SecretResolver,
    runtime: &tokio::runtime::Runtime,
    posture: Posture,
) -> Result<PostgresStore> {
    let audit = runtime
        .block_on(open_audit(config, resolver, Some("caseworkctl"), posture))
        .context("opening the Casework operator audit destination")?;
    Ok(store.with_audit(audit))
}

fn async_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the Casework operator runtime")
}

fn load_runtime_config(
    path: &Path,
    declared: DeclaredPosture,
) -> Result<LoadedRuntimeConfig<RuntimeConfig>> {
    Ok(RuntimeConfig::load(path, declared)?)
}
pub(super) fn check_runtime_config(
    project: &Path,
    path: &Path,
    environment: bool,
    deny_warnings: bool,
    checked: Result<Value>,
    declared: DeclaredPosture,
) -> Result<(Value, BTreeMap<String, String>)> {
    let policy = load_and_check_policy(project).ok();
    let absolute = std::path::absolute(path)?;
    let runtime =
        registry_casework::check_runtime(&absolute, policy.as_ref(), environment, declared);
    // Every setting listed is in the runtime file `runtimeConfig` names, so
    // a line does not repeat the path.
    let explicit_settings = runtime
        .explicit_settings
        .iter()
        .map(|setting| registry_cli_report::ExplicitSettingLine::from_found(setting, None))
        .collect::<Vec<_>>();
    let session_profiles = runtime.session_profiles;
    let runtime = Report::new(runtime.diagnostics);
    let (mut combined, mut checked) = match checked {
        Ok(checked) => {
            let mut report = Report::new(serde_json::from_value(checked["diagnostics"].clone())?);
            if let Some(files) = checked["filesChecked"]
                .as_u64()
                .and_then(|files| usize::try_from(files).ok())
            {
                report.set_files_checked(files);
            }
            (report, Some(checked))
        }
        Err(error) => match crate::configuration_report(&error) {
            Some(report) => (report.clone(), None),
            None => return Err(error),
        },
    };
    combined.extend(runtime);
    registry_platform_config::apply_check_acceptances(project, &mut combined);
    if combined.has_errors()
        || (deny_warnings && registry_platform_config::has_denied_warnings(combined.diagnostics()))
    {
        return Err(combined.into());
    }
    let mut checked = checked
        .take()
        .expect("an error-free project has a check report");
    checked["runtimeConfig"] = json!(path);
    checked["explicitProductionSettings"] = serde_json::to_value(explicit_settings)?;
    checked["diagnostics"] = combined.to_json_value();
    if let Some(files) = combined.files_checked() {
        checked["filesChecked"] = json!(files);
    }
    Ok((checked, session_profiles))
}
pub(super) fn doctor(path: &Path, declared: DeclaredPosture) -> Result<Value> {
    let inputs = ActivationInputs::load(path, declared)?;
    inputs.config.check_runtime_secrets(&inputs.resolver)?;
    let refs = inputs.provider_refs();
    let candidate = inputs.candidate(&refs);
    let store = PostgresStore::connect_runtime(
        &inputs.config.database.as_database_config(),
        &inputs.resolver,
        inputs.development.as_ref(),
    )?;
    let runtime = async_runtime()?;
    runtime.block_on(store.current_user())?;
    let mut plan = runtime.block_on(store.plan_activation(&candidate))?;
    // Already active is an apply refusal, not a health failure. Keep this
    // distinction local to doctor; plan/apply retain their activation rules.
    plan.refusals
        .retain(|refusal| refusal.code != "casework.activation.already-active");
    inputs.config.audit.destination()?.check_writable()?;
    let shortfalls = if plan.active.is_some() {
        runtime.block_on(store.review_staffing_shortfalls(inputs.package.project()))?
    } else {
        Vec::new()
    };
    // Production refused every development-only setting at load; in
    // development each one is listed as a warning, as `bregctl doctor` does.
    let mut diagnostics = inputs.posture_report.diagnostics(path);
    diagnostics.extend(shortfalls.into_iter().map(|queue| {
        Diagnostic::warning(
            "casework.staffing.insufficient-distinct-approvers",
            format!("queues.{queue}"),
            "The serving team has fewer available distinct reviewers than a review stage requires.",
            "Add eligible reviewers to the serving team or review the stage's requiredApprovals.",
        )
    }));
    diagnostics.extend(planned_warnings(&plan));
    diagnostics.extend(inputs.initiator_issuer_warnings());
    diagnostics.extend(runtime.block_on(inputs.blocked_hook_warnings(
        &store,
        plan.active.as_ref(),
        plan.schema_version,
    ))?);

    Ok(
        json!({"ok":plan.refusals.is_empty(),"diagnostics":diagnostics,"command":"doctor","runtimeConfig":path,"packageDigest":inputs.package.digest(),"activation":plan,"checks":{"configuration":"ready","package":"ready","database":"ready","audit":"ready"}}),
    )
}

#[cfg(test)]
mod blocked_work_warning_tests {
    use super::*;
    use registry_casework::{BlockedReviews, OpenReviews, OpenWork};

    #[test]
    fn a_missing_provider_binding_is_a_warning_of_its_own_beside_the_count() {
        let group = |reason: &str, missing_binding| BlockedReviews {
            policy: "correction".into(),
            version: "1".into(),
            reviews: 3,
            oldest_at: Default::default(),
            reasons: vec![reason.into()],
            exit: "do this".into(),
            request_ids: Vec::new(),
            missing_binding,
        };
        let warnings = blocked_work_warnings(&OpenWork {
            reviews: OpenReviews {
                blocked: 6,
                blocked_by: vec![group("queue gone", false), group("no entry", true)],
                ..OpenReviews::default()
            },
            ..OpenWork::default()
        });
        assert_eq!(
            warnings
                .iter()
                .map(|warning| (warning.code.as_str(), warning.path.as_str()))
                .collect::<Vec<_>>(),
            [
                ("casework.open-work.blocked", "effects.openWork"),
                (
                    "casework.open-work.context-provider-unbound",
                    "runtime.yaml:/contextProviders"
                ),
            ]
        );
        assert!(warnings[1].message.starts_with("3 open review(s)"));
    }
}

#[cfg(test)]
mod display_integrity_tests {
    use super::*;

    #[test]
    fn standalone_starter_pins_its_generated_development_requester() {
        let root = crate::canonical_tempdir();
        let project_path = root.path().join("project");
        init(&project_path, "standalone-decision").unwrap();

        let project = load_and_check_policy(&project_path).unwrap();
        let producer = project
            .trusted_producers
            .iter()
            .find(|producer| producer.profile.as_str() == "requester")
            .expect("the standalone requester has a producer binding");
        let plan_path = project_path.join("dev.yaml");
        let plan = registry_platform_yaml::Reader::new(plan_path.display().to_string())
            .scan(&fs::read(&plan_path).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value();

        assert_eq!(plan["issuer"].as_str(), Some(producer.issuer.as_str()));
        assert_eq!(
            plan["people"]["requester"]["subject"].as_str(),
            Some(producer.subject.as_str())
        );
    }

    #[test]
    fn standalone_starter_uses_block_mappings_for_adopter_authored_objects() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "standalone-decision").unwrap();

        let authored = fs::read_to_string(project.join("casework.yaml")).unwrap();
        for flow_mapping in ["context: {", "summary: {", "reference: {", "retention: {"] {
            assert!(
                !authored.contains(flow_mapping),
                "{flow_mapping}:\n{authored}"
            );
        }
        assert!(
            authored.contains("context:\n      mode: submitted"),
            "{authored}"
        );
        assert!(
            authored.contains("summary:\n          type: string\n          maxLength: 160"),
            "{authored}"
        );
        assert!(
            authored.contains("retention:\n      receiptRetentionDays: 30"),
            "{authored}"
        );
    }

    fn assert_typed_authoring_refusal(error: anyhow::Error) {
        let (exit, diagnostic) = crate::classify_failure(crate::CommandKind::Authoring, &error);
        assert_eq!(exit, crate::DOMAIN_REFUSAL_EXIT);
        assert_eq!(diagnostic["code"], "caseworkctl.refused");
    }

    #[test]
    fn authored_project_file_guards_are_typed_domain_refusals() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "standalone-decision").unwrap();

        assert_typed_authoring_refusal(
            project_input_path(&project, "../outside")
                .expect_err("a parent path leaves the project"),
        );
        assert_typed_authoring_refusal(
            read_package_input(&project).expect_err("a package input must be a bounded file"),
        );

        let fixture = project.join("fixtures/symlink.yaml");
        std::os::unix::fs::symlink(project.join("casework.yaml"), &fixture).unwrap();
        assert_typed_authoring_refusal(
            test(&project, false).expect_err("a fixture symlink is not an authored file"),
        );
    }

    #[test]
    fn check_reports_duplicate_display_text_and_deny_warnings_refuses_it() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "standalone-decision").unwrap();
        let path = project.join("casework.yaml");
        let authored = fs::read_to_string(&path).unwrap().replacen(
            "label: Return for correction",
            "label: confirm",
            1,
        );
        fs::write(&path, authored).unwrap();

        let report = check_with_acceptances(&project, false, false)
            .expect("warnings do not normally refuse check");
        let warning = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["code"] == "casework.review-policy.duplicate-outcome-label")
            .expect("the product check reports the duplicate label");
        assert_eq!(
            warning["path"],
            "/reviewPolicies/decision/outcomes/rejected/label"
        );
        let files_without_acceptances = report["filesChecked"].as_u64().unwrap();

        let error = check_with_acceptances(&project, false, true)
            .expect_err("--deny-warnings refuses the warning");
        let report = crate::configuration_report(&error).expect("a structured warning report");
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 1);
        assert_eq!(
            report.diagnostics()[0].code,
            "casework.review-policy.duplicate-outcome-label"
        );

        let scope = warning["scope"]
            .as_object()
            .expect("a stable warning scope");
        fs::write(
            project.join("check-acceptances.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: casework.review-policy.duplicate-outcome-label\n    scope:\n      file: {}\n      path: {}\n    reason: The two outcomes are deliberately phrased alike for this pilot.\n",
                scope["file"].as_str().unwrap(),
                scope["path"].as_str().unwrap(),
            ),
        )
        .unwrap();
        let accepted = check_with_acceptances(&project, false, true)
            .expect("an accepted warning does not make --deny-warnings fail");
        assert_eq!(
            accepted["filesChecked"],
            files_without_acceptances + 1,
            "the present acceptance file is counted once"
        );
        let warning = accepted["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["code"] == "casework.review-policy.duplicate-outcome-label")
            .unwrap();
        assert_eq!(
            warning["acceptedReason"],
            "The two outcomes are deliberately phrased alike for this pilot."
        );
        let mut human = Vec::new();
        crate::render_human(&accepted, &mut human).unwrap();
        assert!(
            String::from_utf8(human)
                .unwrap()
                .contains(&format!("in {} files", files_without_acceptances + 1)),
            "the human summary uses the JSON filesChecked count"
        );

        let mut diagnostics =
            serde_json::from_value::<Vec<Diagnostic>>(accepted["diagnostics"].clone()).unwrap();
        diagnostics[0].accepted_reason = None;
        let mut refused = Report::new(diagnostics);
        refused.push(Diagnostic::error(
            "casework.project.invalid",
            "/project",
            "the project has an unrelated error",
            "Correct the project.",
        ));
        let error = finish_check_with_acceptances(&project, true, Err(refused.into()))
            .expect_err("the unrelated error still refuses the check");
        let report = crate::configuration_report(&error).unwrap();
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.accepted_warning_count(), 1);
        assert_eq!(
            report.diagnostics()[0].accepted_reason.as_deref(),
            Some("The two outcomes are deliberately phrased alike for this pilot.")
        );
    }

    #[test]
    fn check_keeps_accepted_warnings_beside_unserved_capability_errors() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "canonical-review").unwrap();
        let path = project.join("casework.yaml");
        let authored = fs::read_to_string(&path)
            .unwrap()
            .replacen("label: Return for correction", "label: confirm", 1)
            .replacen(
                "capabilities: [human-display, service-status]",
                "capabilities: [human-display, service-status, routing-context]",
                1,
            );
        fs::write(&path, authored).unwrap();
        fs::write(
            project.join("check-acceptances.yaml"),
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: casework.review-policy.duplicate-outcome-label\n    scope:\n      file: casework.yaml\n      path: /reviewPolicies/decision/outcomes/rejected/label\n    reason: The two outcomes are deliberately phrased alike for this pilot.\n",
        )
        .unwrap();

        let error = check_with_acceptances(&project, false, true)
            .expect_err("the unserved provider capability still refuses the check");
        let report = crate::configuration_report(&error).expect("a structured check report");
        assert_eq!(report.error_count(), 1);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.accepted_warning_count(), 1);
        let capability = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "casework.context-provider.unserved-capability")
            .expect("the unserved capability remains an error");
        assert_eq!(
            capability.path,
            "/contextProviders/facility-proposal-context/capabilities"
        );
        let warning = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "casework.review-policy.duplicate-outcome-label")
            .expect("the accepted warning remains visible beside the error");
        assert_eq!(
            warning.accepted_reason.as_deref(),
            Some("The two outcomes are deliberately phrased alike for this pilot.")
        );
    }

    #[test]
    fn check_names_retired_breg_context_exports_and_prescribes_fresh_pairing() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "canonical-review").unwrap();
        let path = project.join("casework.yaml");
        let authored = fs::read_to_string(&path).unwrap().replacen(
            "deploymentRef: facility-registry",
            "deploymentRef: facility-registry\n    description: provider.json",
            1,
        );
        fs::write(&path, authored).unwrap();
        let schema_bytes =
            fs::read_to_string(project.join("schemas/correct-address.schema.json")).unwrap();
        let schema: Value = serde_json::from_str(&schema_bytes).unwrap();
        let mut description = json!({
            "apiVersion": "id.registrystack.org/formats/casework/breg-context-export/v1",
            "kind": "CaseworkBregContextExport",
            "sourceNamespace": "facility-registry",
            "actionId": "correct-address",
            "contextId": "facility-address-context",
            "contract": {
                "id": schema["$id"],
                "revision": schema["x-registry-definition-revision"],
                "schemaDigest": registry_platform_config::sha256_uri(schema_bytes.as_bytes()),
            },
            "schema": schema,
            "schemaBytes": schema_bytes,
        });
        let description_path = project.join("provider.json");
        fs::write(&description_path, serde_json::to_vec(&description).unwrap()).unwrap();
        check(&project, false, false).unwrap();
        for (retired, kind) in [
            (
                "id.registrystack.org/formats/casework/breg-context-export/v1alpha1",
                "CaseworkBregContextExport",
            ),
            (
                "id.registrystack.org/formats/casework/breg-source-description/v1alpha1",
                "CaseworkBregSourceDescription",
            ),
            (
                "registry.registrystack.org/casework-source-description/v1alpha1",
                "BRegCaseworkSourceDescription",
            ),
            (
                "registry.registrystack.org/casework-source-description/v1alpha2",
                "BRegCaseworkSourceDescription",
            ),
        ] {
            description["apiVersion"] = json!(retired);
            description["kind"] = json!(kind);
            fs::write(&description_path, serde_json::to_vec(&description).unwrap()).unwrap();
            let error = check(&project, false, false).unwrap_err();
            let report = crate::configuration_report(&error).unwrap();
            let diagnostic = report
                .diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code == "config.retired-api-version")
                .unwrap_or_else(|| panic!("{retired}: {report:?}"));
            assert_eq!(diagnostic.path, "/apiVersion");
            assert_eq!(diagnostic.source.as_ref().unwrap().file, "provider.json");
            assert!(diagnostic
                .suggested_action
                .contains("caseworkctl provider pair"));
        }
    }

    #[test]
    fn check_keeps_accepted_warnings_beside_late_provider_refusals() {
        for mismatch in ["namespace", "contract"] {
            let root = crate::canonical_tempdir();
            let project = root.path().join("project");
            init(&project, "canonical-review").unwrap();
            let path = project.join("casework.yaml");
            let mut authored = fs::read_to_string(&path)
                .unwrap()
                .replacen("label: Return for correction", "label: confirm", 1)
                .replacen(
                    "deploymentRef: facility-registry",
                    "deploymentRef: facility-registry\n    description: providers/facility-proposal-context.json",
                    1,
                );
            authored = match mismatch {
                "namespace" => authored
                    .replacen(
                        "sourceNamespace: facility-registry",
                        "sourceNamespace: different-registry",
                        1,
                    )
                    .replacen(
                        "sourceNamespaces: [facility-registry]",
                        "sourceNamespaces: [different-registry]",
                        1,
                    ),
                "contract" => authored.replacen(
                    "revision: sha256:d66f9fa80d136e3f8a9e8c30bf03e5922e7ecfe980854282413f6e4f07694b47",
                    "revision: sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    1,
                ),
                _ => unreachable!(),
            };
            fs::write(&path, authored).unwrap();
            fs::write(
                project.join("check-acceptances.yaml"),
                "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: casework.review-policy.duplicate-outcome-label\n    scope:\n      file: casework.yaml\n      path: /reviewPolicies/decision/outcomes/rejected/label\n    reason: The two outcomes are deliberately phrased alike for this pilot.\n",
            )
            .unwrap();
            let schema_bytes =
                fs::read_to_string(project.join("schemas/correct-address.schema.json")).unwrap();
            let schema: Value = serde_json::from_str(&schema_bytes).unwrap();
            let description = json!({
                "apiVersion": registry_casework_breg::DESCRIPTION_API_VERSION,
                "kind": registry_casework_breg::DESCRIPTION_KIND,
                "sourceNamespace": "facility-registry",
                "actionId": "correct-address",
                "contextId": "facility-address-context",
                "contract": {
                    "id": schema["$id"],
                    "revision": schema["x-registry-definition-revision"],
                    "schemaDigest": registry_platform_config::sha256_uri(schema_bytes.as_bytes()),
                },
                "schema": schema,
                "schemaBytes": schema_bytes,
            });
            fs::create_dir(project.join("providers")).unwrap();
            fs::write(
                project.join("providers/facility-proposal-context.json"),
                serde_json::to_vec(&description).unwrap(),
            )
            .unwrap();

            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = crate::main_entry_from(
                [
                    "caseworkctl".into(),
                    "--format=json".into(),
                    "check".into(),
                    project.into_os_string(),
                    "--deny-warnings".into(),
                ],
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(
                exit,
                std::process::ExitCode::from(crate::DOMAIN_REFUSAL_EXIT),
                "{mismatch}"
            );
            assert!(stderr.is_empty(), "{mismatch}");
            let report: Value = serde_json::from_slice(&stdout).unwrap();
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 2, "{mismatch}: {report}");
            let refusal = diagnostics
                .iter()
                .find(|diagnostic| diagnostic["code"] == "caseworkctl.refused")
                .unwrap_or_else(|| {
                    panic!(
                        "the late {mismatch} mismatch keeps its existing generic refusal: {report}"
                    )
                });
            assert_eq!(refusal["path"], "runtime");
            assert_eq!(refusal["message"], "The authored input was refused.");
            assert_eq!(
                refusal["suggestedAction"],
                "Correct the named input or runtime dependency, then retry."
            );
            let warning = diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic["code"] == "casework.review-policy.duplicate-outcome-label"
                })
                .expect("the accepted warning remains visible beside the late refusal");
            assert_eq!(
                warning["acceptedReason"],
                "The two outcomes are deliberately phrased alike for this pilot."
            );
            let rendered = String::from_utf8(stdout).unwrap();
            assert!(!rendered.contains("facility-registry"));
            assert!(!rendered.contains("different-registry"));
        }
    }

    #[test]
    fn check_treats_invalid_authored_provider_exports_as_domain_refusals() {
        for malformed in ["empty", "wrong-shape", "invalid-export"] {
            let root = crate::canonical_tempdir();
            let project = root.path().join("project");
            init(&project, "canonical-review").unwrap();
            let project_file = project.join("casework.yaml");
            let authored = fs::read_to_string(&project_file).unwrap().replacen(
                "deploymentRef: facility-registry",
                "deploymentRef: facility-registry\n    description: providers/facility-proposal-context.json",
                1,
            );
            fs::write(&project_file, authored).unwrap();
            fs::create_dir(project.join("providers")).unwrap();

            let schema_bytes =
                fs::read_to_string(project.join("schemas/correct-address.schema.json")).unwrap();
            let schema: Value = serde_json::from_str(&schema_bytes).unwrap();
            let invalid_export = json!({
                "apiVersion": "private-api-canary",
                "kind": registry_casework_breg::DESCRIPTION_KIND,
                "sourceNamespace": "private-source-canary",
                "actionId": "correct-address",
                "contextId": "facility-address-context",
                "contract": {
                    "id": schema["$id"],
                    "revision": schema["x-registry-definition-revision"],
                    "schemaDigest": registry_platform_config::sha256_uri(schema_bytes.as_bytes()),
                },
                "schema": schema,
                "schemaBytes": schema_bytes,
            });
            let bytes = match malformed {
                "empty" => Vec::new(),
                "wrong-shape" => b"{}".to_vec(),
                "invalid-export" => serde_json::to_vec(&invalid_export).unwrap(),
                _ => unreachable!(),
            };
            fs::write(
                project.join("providers/facility-proposal-context.json"),
                bytes,
            )
            .unwrap();

            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = crate::main_entry_from(
                [
                    "caseworkctl".into(),
                    "--format=json".into(),
                    "check".into(),
                    project.into_os_string(),
                ],
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(
                exit,
                std::process::ExitCode::from(crate::DOMAIN_REFUSAL_EXIT),
                "{malformed}: {}",
                String::from_utf8_lossy(&stdout)
            );
            assert!(stderr.is_empty(), "{malformed}");
            let report: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(report["status"], "domain-refusal", "{malformed}");
            assert_eq!(
                report["diagnostics"][0]["code"], "caseworkctl.refused",
                "{malformed}"
            );
            let rendered = String::from_utf8(stdout).unwrap();
            assert!(!rendered.contains("private-api-canary"), "{malformed}");
            assert!(!rendered.contains("private-source-canary"), "{malformed}");
        }
    }

    #[test]
    fn late_check_errors_merge_typed_findings_and_preserve_operational_errors() {
        let warning = Diagnostic::warning(
            "casework.project.advisory",
            "/project",
            "Review this project setting.",
            "Confirm the intended setting.",
        );
        let typed_error = Diagnostic::error(
            "casework.project.invalid",
            "/project",
            "The project setting is invalid.",
            "Correct the project setting.",
        );
        let retained = Report::new(vec![warning.clone()]);
        let refused = Report::new(vec![warning, typed_error]);

        let error = finish_late_check_error(retained, 4, refused.into())
            .expect_err("a typed domain refusal still refuses the check");
        let combined = crate::configuration_report(&error).expect("an aggregate report");
        assert_eq!(combined.files_checked(), Some(4));
        assert_eq!(combined.error_count(), 1);
        assert_eq!(combined.warning_count(), 1);
        assert_eq!(
            combined.diagnostics().len(),
            2,
            "the warning is not duplicated"
        );
        assert_eq!(combined.diagnostics()[1].code, "casework.project.invalid");

        let unavailable = std::io::Error::other("late input is unavailable");
        let error = finish_late_check_error(Report::default(), 1, unavailable.into())
            .expect_err("an I/O failure remains operational");
        assert!(error.chain().any(|cause| cause.is::<std::io::Error>()));
        assert!(crate::configuration_report(&error).is_none());
    }

    #[test]
    fn production_check_requires_a_paired_context_provider_at_its_authored_path() {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "canonical-review").unwrap();

        check(&project, false, false)
            .expect("ordinary authoring check permits a provider that is not paired yet");

        let assert_pairing_diagnostic = |error: anyhow::Error| {
            let report =
                crate::configuration_report(&error).expect("a structured authored diagnostic");
            assert_eq!(report.error_count(), 1);
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(
                diagnostic.code,
                "casework.context-provider.missing-description"
            );
            assert_eq!(
                diagnostic.path,
                "/contextProviders/facility-proposal-context/description"
            );
            assert!(diagnostic.message.contains("facility-proposal-context"));
            assert_eq!(
                diagnostic.suggested_action,
                "Run `caseworkctl provider pair` for `facility-proposal-context`, then retry the production check."
            );
            assert_eq!(diagnostic.artifact.as_deref(), Some("CaseworkProject"));
            let source = diagnostic
                .source
                .as_ref()
                .expect("the diagnostic retains its authored source");
            assert_eq!(
                source.file,
                project.join("casework.yaml").display().to_string()
            );
            assert!(source.line.is_some(), "the provider declaration has a line");
            assert!(
                source.column.is_some(),
                "the provider declaration has a column"
            );
        };
        assert_pairing_diagnostic(
            check(&project, true, false)
                .expect_err("production check requires the exact package input closure"),
        );

        let package_root = root.path().join("package");
        assert_pairing_diagnostic(
            package(&project, &package_root, None)
                .expect_err("packaging reuses the authored pairing diagnostic"),
        );
        assert!(!package_root.exists(), "the refused check wrote a package");
    }
}

#[cfg(test)]
#[path = "../../registry-casework/tests/support/marked_provider.rs"]
mod marked_provider;

#[cfg(test)]
#[test]
fn operator_provider_applies_peer_policy_to_marked_breg_response() {
    let fixture = marked_provider::Fixture::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for posture in marked_provider::POSTURES {
        let inputs = ActivationInputs::load(&fixture.runtime, posture).unwrap();
        let [provider] = inputs.providers.as_slice() else {
            panic!("expected the one declared provider");
        };
        runtime.block_on(fixture.assert_policy(provider.as_ref(), posture.posture));
    }
    fixture.finish();
}

#[cfg(test)]
mod doctor_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const CANARY: &str = "DOCTOR_SECRET_VALUE_CANARY";

    fn setup(previous_key_ref: Option<&str>) -> (tempfile::TempDir, PathBuf) {
        let root = crate::canonical_tempdir();
        let project = root.path().join("project");
        init(&project, "standalone-decision").unwrap();
        let package_root = root.path().join("package");
        package(&project, &package_root, None).unwrap();
        let secrets = root.path().join("secrets");
        fs::create_dir(&secrets).unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, bytes) in [
            (
                "runtime-url",
                "postgresql://casework@127.0.0.1:1/casework?sslmode=require&connect_timeout=1",
            ),
            ("audit-key", CANARY),
            ("completion-key", "synthetic-doctor-completion-key!"),
        ] {
            write_secret(&secrets.join(name), bytes.as_bytes(), 0o600);
        }
        let mut config = json!({
            "apiVersion":registry_casework::RUNTIME_CONFIG_API_VERSION,"kind":registry_casework::RUNTIME_CONFIG_KIND,
            "identity":{"databaseId":"doctor-preflight"},"package":{"root":package_root},
            "listener":{"bind":"127.0.0.1:8100","tlsTermination":"loopback-plaintext","networkExposure":"private-address"},
            "secretProviders":{"file":{"root":secrets}},
            "database":{"runtimeUrlRef":"secret:file/runtime-url","migrationUrlRef":"secret:file/absent-migration-url"},
            "authentication":{"oidc":{"issuers":{"main":{"issuer":"https://identity.example.test","audience":"urn:example:casework","allowedClients":["casework-test"]}}}},
            "audit":{"path":root.path().join("audit.ndjson"),"hashKeyRef":"secret:file/audit-key", "retentionDays": 90},
            "destinations":{"hooks":{"receiver":{"url":"https://completion.example.test/reviews","hmacSha256KeyRef":"secret:file/completion-key"}}}
        });
        if let Some(reference) = previous_key_ref {
            config["destinations"]["hooks"]["receiver"]["previousHmacSha256KeyRef"] =
                json!(reference);
        }
        let runtime = root.path().join("runtime.yaml");
        fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();
        (root, runtime)
    }

    fn write_secret(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn doctor_refuses_startup_only_secrets_before_connecting_to_the_database() {
        for (name, field) in [
            ("audit-key", "audit.hashKeyRef"),
            (
                "completion-key",
                "destinations.hooks.receiver.hmacSha256KeyRef",
            ),
        ] {
            let (root, runtime) = setup(None);
            fs::remove_file(root.path().join("secrets").join(name)).unwrap();
            let error = doctor(
                &runtime,
                DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
            .unwrap_err();
            let shown = format!("{error:#}");
            assert!(shown.contains(field), "{shown}");
            assert!(!shown.contains("database connection"), "{shown}");
            assert!(!shown.contains(CANARY), "{shown}");
            for format in ["human", "json"] {
                let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
                let exit = crate::main_entry_from(
                    [
                        "caseworkctl".into(),
                        "--format".into(),
                        format.into(),
                        "doctor".into(),
                        "--runtime-config".into(),
                        runtime.as_os_str().to_owned(),
                    ],
                    &mut stdout,
                    &mut stderr,
                );
                assert_eq!(
                    exit,
                    std::process::ExitCode::from(crate::DOMAIN_REFUSAL_EXIT)
                );
                let shown = format!(
                    "{}{}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
                assert!(shown.contains(field), "{shown}");
                assert!(!shown.contains(CANARY), "{shown}");
                if format == "json" {
                    let report: Value = serde_json::from_slice(&stdout).unwrap();
                    assert_eq!(
                        report["diagnostics"][0]["code"],
                        "casework.runtime.secret-unavailable"
                    );
                    assert!(stderr.is_empty());
                } else {
                    assert!(stdout.is_empty());
                }
            }
            assert!(!root.path().join("audit.ndjson").exists());
        }
    }

    #[test]
    fn doctor_refuses_an_oversized_completion_signing_key() {
        assert_doctor_refuses_completion_key(&[b'x'; 65], false, "65 bytes");
    }

    #[test]
    fn doctor_refuses_repeated_completion_signing_key_bytes() {
        assert_doctor_refuses_completion_key(
            &[b'x'; 32],
            true,
            "To rotate, write 32 new random bytes",
        );
    }

    #[test]
    fn doctor_refuses_an_empty_completion_signing_key() {
        assert_doctor_refuses_completion_key(b"", false, "Store a non-empty value");
    }

    fn assert_doctor_refuses_completion_key(bytes: &[u8], repeat: bool, expected: &str) {
        let (root, runtime) = setup(repeat.then_some("secret:file/previous-key"));
        write_secret(&root.path().join("secrets/completion-key"), bytes, 0o600);
        let path = if repeat {
            write_secret(&root.path().join("secrets/previous-key"), bytes, 0o600);
            "/destinations/hooks/receiver/previousHmacSha256KeyRef"
        } else {
            "/destinations/hooks/receiver/hmacSha256KeyRef"
        };
        let error = doctor(
            &runtime,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap_err();
        let report = error.downcast_ref::<Report>().expect("doctor diagnostic");
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one completion key diagnostic");
        };
        assert_eq!(diagnostic.path, path);
        let message = report.to_json_value().to_string();
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains(CANARY));
    }

    #[test]
    fn serving_preflight_accepts_present_secrets_without_a_migration_credential() {
        let (root, runtime) = setup(None);
        let loaded = load_runtime_config(
            &runtime,
            DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap();
        let config = loaded.config;
        let resolver = secret_resolver(&config, loaded.development.as_ref()).unwrap();
        config.check_runtime_secrets(&resolver).unwrap();
        assert!(!root.path().join("secrets/absent-migration-url").exists());
        assert!(!root.path().join("audit.ndjson").exists());
    }

    #[test]
    fn serving_preflight_names_all_unusable_secrets_without_printing_values() {
        for condition in ["mode", "empty", "nul", "oversized", "symlink"] {
            let (root, runtime) = setup(None);
            let audit = root.path().join("secrets/audit-key");
            match condition {
                "mode" => write_secret(&audit, CANARY.as_bytes(), 0o666),
                "empty" => write_secret(&audit, b"", 0o600),
                "nul" => write_secret(&audit, format!("{CANARY}\0").as_bytes(), 0o600),
                "oversized" => write_secret(
                    &audit,
                    &vec![b'x'; registry_platform_config::MAX_SECRET_BYTES + 1],
                    0o600,
                ),
                "symlink" => {
                    let outside = root.path().join("outside-secret");
                    write_secret(&outside, CANARY.as_bytes(), 0o600);
                    fs::remove_file(&audit).unwrap();
                    std::os::unix::fs::symlink(outside, &audit).unwrap();
                }
                _ => unreachable!(),
            }
            fs::remove_file(root.path().join("secrets/completion-key")).unwrap();
            let loaded = load_runtime_config(
                &runtime,
                DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
            .unwrap();
            let config = loaded.config;
            let resolver = secret_resolver(&config, loaded.development.as_ref()).unwrap();
            let report = config.check_runtime_secrets(&resolver).unwrap_err();
            let paths = report
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.path.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                paths,
                [
                    "/audit/hashKeyRef",
                    "/destinations/hooks/receiver/hmacSha256KeyRef"
                ],
                "{condition}"
            );
            for shown in [report.render_human(), report.to_json_value().to_string()] {
                assert!(!shown.contains(CANARY), "{condition}: {shown}");
                assert!(!shown.contains("secret:file/"), "{condition}: {shown}");
            }
        }
    }
}
