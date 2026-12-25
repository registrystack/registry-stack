// SPDX-License-Identifier: Apache-2.0
//! Match each runtime's verified package to the project named in service.yaml.
//! The operator keeps the prepared inputs fixed between inspection and launch.

use super::refusal;
use registry_evidence::bundle::Bundle;
use registry_evidence_authoring::{
    compile::{compile_with_pack_routes, CheckedPackRoute},
    layout::{MAX_DERIVATION_BYTES, MAX_SOURCE_ARTIFACT_BYTES},
    project::{read_project, validate_project, EvidenceProject, PROJECT_FILE},
};
use registry_platform_audit::AuditDestination;
use registry_platform_config::{sha256_uri, DeclaredPosture};
use rustix::fs::{open, openat, Mode, OFlags};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tracing_subscriber::filter::LevelFilter;

// A product serves the values verified here. A second load can retain large
// temporary allocations and would reopen the reviewed package.
pub(super) enum Member {
    Register(Box<registry_breg::startup::StartupInputs>),
    Casework(Box<registry_casework::StartupInputs>),
    Coordinator(Box<registry_coordinator::service::StartupInputs>),
    Messaging(Box<registry_messaging::runtime::StartupInputs>),
    Evidence(Box<registry_evidence::bundle::DeploymentInputs>),
    Scheduling(Box<registry_scheduling::runtime::StartupInputs>),
    Documents(Box<registry_documents::runtime::StartupInputs>),
    Discovery(Box<registry_discovery::StartupInputs>),
    Adapter(Box<registry_adapter::serve::StartupInputs>),
}

impl Member {
    /// The same product without the work it does on its own that sends, retries
    /// or erases. [`super::SENDING`] says which products can.
    pub(super) fn without_sending(self) -> Result<Self, String> {
        Ok(match self {
            Self::Register(inputs) => Self::Register(Box::new(inputs.without_sending())),
            Self::Casework(inputs) => Self::Casework(Box::new(inputs.without_sending())),
            Self::Coordinator(inputs) => Self::Coordinator(Box::new(inputs.without_sending())),
            Self::Messaging(inputs) => Self::Messaging(Box::new(inputs.without_sending())),
            Self::Scheduling(inputs) => Self::Scheduling(Box::new(inputs.without_sending())),
            Self::Documents(inputs) => Self::Documents(Box::new(inputs.without_sending())),
            Self::Evidence(_) | Self::Discovery(_) | Self::Adapter(_) => {
                return Err("it cannot be served without sending".to_owned())
            }
        })
    }

    /// Whether this is an Evidence that signs status lists from its ledger.
    pub(super) fn publishes_credential_status(&self) -> bool {
        matches!(self, Self::Evidence(inputs)
            if inputs.runtime().config.credential_status.is_some())
    }
}

/// Where a product writes its audit entries.
pub(super) enum Audit {
    File(PathBuf),
    Stdout,
    /// Discovery serves public metadata and keeps no journal.
    Absent,
}

/// The products' settings hold a path exactly when the destination is a file.
impl From<Option<PathBuf>> for Audit {
    fn from(path: Option<PathBuf>) -> Self {
        path.map_or(Self::Stdout, Self::File)
    }
}

/// What one product's own loader accepted. Placement reads the decoded
/// configuration, so an expression such as `${VAR}` has its value here.
pub(super) struct Verified {
    pub package: String,
    /// The API listener, then the metrics listener if there is one.
    pub listeners: Vec<SocketAddr>,
    pub audit: Audit,
    /// How long the host waits for the product after a stop request. Without a
    /// limit it waits until the product has ended.
    pub stop_within: Option<Duration>,
    /// The level the product's own server would log at.
    pub log_level: LevelFilter,
    pub member: Member,
}

/// The value of a product's log level variable, if it is set. One that is not
/// Unicode is still set, and no product knows it as a level.
fn log_variable(name: &str) -> Option<String> {
    std::env::var_os(name).map(as_text)
}

fn as_text(value: std::ffi::OsString) -> String {
    value.to_string_lossy().into_owned()
}

/// Evidence's own server also takes filter directives.
fn evidence_log_level(value: Option<&str>) -> Result<LevelFilter, String> {
    match value {
        None | Some("info") => Ok(LevelFilter::INFO),
        Some("warn") => Ok(LevelFilter::WARN),
        Some("error") => Ok(LevelFilter::ERROR),
        _ => Err(
            "EVIDENCE_LOG must be one of error, warn, info. This host refuses other levels and \
             filter directives, because they can raise tracing until the log holds the contents \
             of requests"
                .to_owned(),
        ),
    }
}

/// Casework's own limit on its requests and workers.
const CASEWORK_STOP: Duration = Duration::from_secs(30);
/// This host's choice. Messaging limits one attempt to send to sixty seconds
/// and an overrun of one, and the rest is for the record of its outcome. It sets
/// no limit on its requests, its sweeps or the stop as a whole.
const MESSAGING_STOP: Duration = Duration::from_secs(65);
/// Scheduling gives the requests in flight thirty seconds, and five are for its
/// workers to end.
const SCHEDULING_STOP: Duration = Duration::from_secs(35);
/// This host's choice. The Adapter does the same. It ends every exchange with
/// its source at its own deadline, and five seconds are for it to journal and
/// answer the request. Nothing in the Adapter limits those.
const ADAPTER_STOP: Duration =
    registry_adapter::engine::route::EXCHANGE_DEADLINE.saturating_add(Duration::from_secs(5));

/// How a package compares with its declared project. A refusal names the first
/// file that differs, or `None` where no single file is the difference.
type Comparison<T = ()> = Result<T, Option<String>>;

fn differs(file: Option<String>) -> String {
    let refusal = "package differs from service.yaml project";
    match file {
        Some(file) => format!("{refusal}: {file}"),
        None => refusal.to_owned(),
    }
}

/// Load one product as its own server does, under the declared posture, and
/// match its package to the project. A refusal is the product's own text.
pub(super) fn verify(
    product: &'static str,
    project: &Path,
    runtime: &Path,
    posture: DeclaredPosture,
) -> Result<Verified, String> {
    match product {
        "breg" => {
            use registry_breg::startup::{select_operational_log_level, StartupInputs};
            let inputs = StartupInputs::load(runtime, posture)
                .map_err(|error| refusal::breg(error, runtime))?;
            let package = inputs.package();
            breg_matches(project, package.manifest()).map_err(differs)?;
            let config = inputs.config();
            Ok(Verified {
                package: package.package_digest().to_owned(),
                listeners: std::iter::once(config.listener().bind())
                    .chain(config.metrics_listener().map(|metrics| metrics.bind()))
                    .collect(),
                audit: match config.audit().destination() {
                    AuditDestination::File(file) => Audit::File(file.path().to_owned()),
                    AuditDestination::Stdout | AuditDestination::Stderr => Audit::Stdout,
                },
                stop_within: Some(config.operational_timeouts().shutdown_grace),
                log_level: select_operational_log_level(
                    log_variable("BREG_LOG").as_deref(),
                    config.log_level().as_str(),
                )
                .map_err(|error| refusal::breg(error, runtime))?,
                member: Member::Register(Box::new(inputs)),
            })
        }
        "casework" => {
            let inputs = registry_casework::StartupInputs::load(runtime, posture)
                .map_err(|error| refusal::casework(&error))?;
            let (config, package) = (inputs.config(), inputs.package());
            let verified =
                registry_casework::verify_casework_package(&config.package, package.project())
                    .map_err(|error| error.to_string())?;
            // The native loader closes the file set over policy, display schemas
            // and context exports. REVISION belongs to packaging, not authoring.
            if package.digest() != verified.digest() {
                return Err(differs(None));
            }
            files_match(project, &verified, &registry_casework::package_limits())
                .map_err(differs)?;
            Ok(Verified {
                package: package.digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.clone().into(),
                stop_within: Some(CASEWORK_STOP),
                log_level: registry_casework::operational_log_level(
                    log_variable("CASEWORK_LOG").as_deref(),
                )
                .map_err(|error| refusal::casework(&error))?,
                member: Member::Casework(Box::new(inputs)),
            })
        }
        "messaging" => {
            use registry_messaging::runtime::{operational_log_level, StartupInputs};
            let inputs = StartupInputs::load(runtime, posture).map_err(refusal::messaging)?;
            let (config, prepared) = (inputs.config(), inputs.package());
            messaging_matches(project, prepared).map_err(differs)?;
            Ok(Verified {
                package: prepared.package.digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.clone().into(),
                stop_within: Some(MESSAGING_STOP),
                log_level: operational_log_level(log_variable("MESSAGING_LOG").as_deref())
                    .map_err(refusal::messaging)?,
                member: Member::Messaging(Box::new(inputs)),
            })
        }
        "evidence" => {
            use registry_evidence::cli::{
                removed_runtime_input, REMOVED_RUNTIME_ENVIRONMENT_VARIABLE,
            };
            if let Some(refused) = removed_runtime_input(
                std::iter::empty::<&str>(),
                std::env::var_os(REMOVED_RUNTIME_ENVIRONMENT_VARIABLE).is_some(),
            ) {
                return Err(refused.to_owned());
            }
            let inputs = registry_evidence::bundle::DeploymentInputs::load(runtime, posture)
                .map_err(refusal::evidence_inputs)?;
            let bundle = inputs.bundle();
            evidence_matches(project, bundle).map_err(differs)?;
            let config = &inputs.runtime().config;
            Ok(Verified {
                package: bundle.package_digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.as_ref().map(PathBuf::from).into(),
                // Its grace is a target. It waits for the evaluations it
                // admitted, to sign and audit them, and also for open
                // connections and for its own initialization. The service
                // manager's timeout is the final limit.
                stop_within: None,
                log_level: evidence_log_level(log_variable("EVIDENCE_LOG").as_deref())?,
                member: Member::Evidence(Box::new(inputs)),
            })
        }
        "scheduling" => {
            use registry_scheduling::{
                config::{package_limits, verify_scheduling_package},
                runtime::StartupInputs,
            };
            let inputs = StartupInputs::load(runtime, posture)
                .map_err(|error| refusal::scheduling(&error))?;
            let config = inputs.config();
            let verified = verify_scheduling_package(&config.package)
                .map_err(|error| refusal::scheduling(&error.into()))?;
            if inputs.package_digest() != verified.digest() {
                return Err(differs(None));
            }
            files_match(project, &verified, &package_limits()).map_err(differs)?;
            Ok(Verified {
                package: inputs.package_digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.clone().into(),
                stop_within: Some(SCHEDULING_STOP),
                // Its own server reads RUST_LOG, which is not a product's own.
                log_level: LevelFilter::INFO,
                member: Member::Scheduling(Box::new(inputs)),
            })
        }
        "documents" => {
            use registry_documents::{
                package::{package_limits, PACKAGE_COMMAND},
                runtime::{operational_log_level, StartupInputs},
                transfer::TransferDeadline,
            };
            let inputs =
                StartupInputs::load(runtime, posture).map_err(|error| error.to_string())?;
            let (config, loaded) = (inputs.config(), inputs.package());
            let verified = config
                .package
                .verify_package(&package_limits(), PACKAGE_COMMAND)
                .map_err(|error| error.naming_root_as("package.root").to_string())?;
            if loaded.digest != verified.digest() {
                return Err(differs(None));
            }
            files_match(project, &verified, &package_limits()).map_err(differs)?;
            Ok(Verified {
                package: loaded.digest.clone(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.clone().into(),
                // This host's choice: the product's own deadline for the
                // transfer of the largest document the storage accepts. The
                // product limits no other request or worker.
                stop_within: Some(
                    TransferDeadline::new(&config.transfers)
                        .for_length(config.storage.maximum_document_bytes()),
                ),
                log_level: operational_log_level(log_variable("DOCUMENTS_LOG").as_deref())
                    .map_err(|error| error.to_string())?,
                member: Member::Documents(Box::new(inputs)),
            })
        }
        "discovery" => {
            use registry_discovery::{LogLevel, StartupInputs};
            let inputs =
                StartupInputs::load(runtime, posture).map_err(|error| error.to_string())?;
            let config = inputs.config();
            discovery_matches(project, inputs.index()).map_err(differs)?;
            Ok(Verified {
                package: inputs.package_digest().to_owned(),
                listeners: vec![config.listener.bind.socket_addr()],
                audit: Audit::Absent,
                stop_within: Some(config.limits.shutdown_grace()),
                log_level: match config.log_level {
                    LogLevel::Error => LevelFilter::ERROR,
                    LogLevel::Warn => LevelFilter::WARN,
                    LogLevel::Info => LevelFilter::INFO,
                },
                member: Member::Discovery(Box::new(inputs)),
            })
        }
        // The Adapter has no package. It serves the declared project itself,
        // with the profile and the pack that stand beside it.
        "adapter" => {
            use registry_adapter_core::{database_use, serves_write, DatabaseUse, StateNeeds};
            let inputs =
                registry_adapter::serve::StartupInputs::load(project, None, None, runtime, posture)
                    .map_err(|error| error.to_string())?;
            let loaded = inputs.loaded();
            let served = loaded.served.iter().map(|served| served.operation.as_str());
            let needs = StateNeeds {
                serves_write: serves_write(&loaded.profile, served),
                hosts_payments: false,
            };
            let config = &loaded.runtime;
            if matches!(
                database_use(config.database.as_ref(), needs),
                Ok(DatabaseUse::DeclaredUnused)
            ) {
                return Err(PAYMENTS_ELSEWHERE.to_owned());
            }
            Ok(Verified {
                package: loaded.deployment.clone(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .as_ref()
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path.clone().into(),
                stop_within: Some(ADAPTER_STOP),
                log_level: LevelFilter::INFO,
                member: Member::Adapter(Box::new(inputs)),
            })
        }
        _ => Err("unsupported product".to_owned()),
    }
}

/// A runtime file cannot name payments. A database that no served operation
/// uses is how one shows that it was written for a payment host.
const PAYMENTS_ELSEWHERE: &str = "its runtime.yaml declares a database that only payments would \
     use, and this host serves no payments. Run `adapter serve --payments-config` as a process of \
     its own, or remove the database block to serve the record facade here";

/// Whether the package holds the project's own files, byte for byte. REVISION
/// and the digest list belong to packaging, not authoring.
fn files_match(
    project: &Path,
    verified: &registry_platform_config::package::VerifiedPackage,
    limits: &registry_platform_config::package::PackageLimits,
) -> Comparison {
    let changed = verified
        .files()
        .filter(|path| !registry_platform_config::package::is_envelope_file(path))
        .find(|path| {
            read_asset(project, path, limits.max_file_bytes)
                .is_none_or(|bytes| verified.file_digest(path) != Some(sha256_uri(&bytes)))
        });
    changed.map_or(Ok(()), |path| Err(Some(path.to_string())))
}

/// Whether the index was built from the project's enabled origins and all of
/// its mappings. What the origins published when it was built is not in the
/// project, so the package digest alone covers that.
fn discovery_matches(project: &Path, index: &registry_discovery::DiscoveryIndex) -> Comparison {
    if discovery_origins_match(project, index).is_none() {
        return Err(Some("origins.yaml".to_owned()));
    }
    discovery_mappings_match(project, index).ok_or_else(|| Some("mappings".to_owned()))
}

fn discovery_document(project: &Path, path: &str) -> Option<serde_json::Value> {
    use registry_platform_yaml::{Reader, MAXIMUM_DOCUMENT_BYTES};

    let bytes = read_asset(project, path, MAXIMUM_DOCUMENT_BYTES as u64)?;
    Some(Reader::new(path).scan(&bytes).ok()??.to_json_value())
}

fn discovery_origins_match(
    project: &Path,
    index: &registry_discovery::DiscoveryIndex,
) -> Option<()> {
    use registry_discovery::OriginKind;

    let mut origins = BTreeMap::new();
    for (id, origin) in discovery_document(project, "origins.yaml")?["origins"].as_object()? {
        if origin["enabled"] == false {
            continue;
        }
        let kind = match origin["profile"].as_str()? {
            "registry-discovery-v1" => OriginKind::Evidence,
            "dcat-jsonld" => OriginKind::Dcat,
            "dsp-2025-1" => OriginKind::Dsp,
            _ => return None,
        };
        origins.insert(
            id.clone(),
            (origin["catalogUrl"].as_str()?.to_owned(), kind),
        );
    }
    let indexed = index
        .origins
        .iter()
        .map(|origin| {
            let from = (origin.catalog_url.clone(), origin.effective_kind());
            (origin.origin_id.clone(), from)
        })
        .collect::<BTreeMap<_, _>>();
    (origins == indexed).then_some(())
}

fn discovery_mappings_match(
    project: &Path,
    index: &registry_discovery::DiscoveryIndex,
) -> Option<()> {
    let mut mappings = BTreeMap::new();
    for entry in std::fs::read_dir(project.join("mappings")).ok()? {
        let name = entry.ok()?.file_name().into_string().ok()?;
        let mapping = discovery_document(project, &format!("mappings/{name}"))?;
        let mut alternatives = BTreeMap::new();
        for alternative in mapping["alternatives"].as_array()? {
            let types = alternative["evidenceTypeIds"].as_array()?.iter();
            alternatives.insert(
                alternative["evidenceTypeListId"].as_str()?.to_owned(),
                types
                    .map(|id| id.as_str().map(str::to_owned))
                    .collect::<Option<BTreeSet<_>>>()?,
            );
        }
        let text = |key: &str| mapping[key].as_str().map(str::to_owned);
        mappings.insert(
            text("mappingId")?,
            (
                text("mappingAuthorityId")?,
                text("requirementId")?,
                text("jurisdiction"),
                alternatives,
            ),
        );
    }
    let compiled = index
        .mappings
        .iter()
        .map(|mapping| {
            let alternatives = mapping.alternatives.iter().map(|alternative| {
                let types = alternative.evidence_type_ids.iter().cloned().collect();
                (alternative.evidence_type_list_id.clone(), types)
            });
            (
                mapping.mapping_id.clone(),
                (
                    mapping.mapping_authority_id.clone(),
                    mapping.requirement_id.clone(),
                    mapping.jurisdiction.clone(),
                    alternatives.collect(),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    (mappings == compiled).then_some(())
}

fn messaging_matches(
    project: &Path,
    prepared: &registry_messaging::package::LoadedPackage,
) -> Comparison {
    let source = registry_messaging::package::load_project(project).map_err(|_| None)?;
    if source.files == prepared.files {
        return Ok(());
    }
    let packaged = prepared.files.iter().map(|file| (file, &source.files));
    let declared = source.files.iter().map(|file| (file, &prepared.files));
    Err(packaged
        .chain(declared)
        .find(|(file, others)| !others.contains(file))
        .map(|(file, _)| file.path.clone()))
}

fn breg_matches(project: &Path, manifest: &registry_breg::package::PackageManifest) -> Comparison {
    use registry_breg::package::PackageFileRole::*;
    for file in &manifest.files {
        // BReg validates derivation and generated outputs on load. Compare the
        // original captured inputs, including the journeys used for packaging.
        let relative = match file.role {
            SourceProject => Some("registry.yaml"),
            SourceProjectPlannerScript | SourceProjectEvidenceContract => {
                file.path.strip_prefix("source/project/")
            }
            SourceModule | SourceModuleAsset | SourceModulePlannerScript => {
                file.path.strip_prefix("source/")
            }
            FixtureJourneys => Some(file.path.as_str()),
            _ => continue,
        };
        let relative = relative.ok_or(None)?;
        if read_asset(project, relative, file.size)
            .is_none_or(|bytes| sha256_uri(&bytes) != file.sha256)
        {
            return Err(Some(relative.to_owned()));
        }
    }
    Ok(())
}

// Follow only plain project members. Never follow a link to an operator file
// or block on a pipe, even when the member is named by an authored document.
fn read_asset(root: &Path, relative: &str, limit: u64) -> Option<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let mut parts = Path::new(relative).components();
    let Component::Normal(name) = parts.next_back()? else {
        return None;
    };
    let mut parent = open(root, flags | OFlags::DIRECTORY, Mode::empty()).ok()?;
    for part in parts {
        let Component::Normal(segment) = part else {
            return None;
        };
        parent = openat(&parent, segment, flags | OFlags::DIRECTORY, Mode::empty()).ok()?;
    }
    let file = File::from(openat(&parent, name, flags, Mode::empty()).ok()?);
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit.checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

// Evidence lowers authored definitions into the governed bundle alongside
// target settings. Compare the compiler's projection and generated artifacts,
// leaving the issuer, signing identity and activated authority to the loader.
// A compiled artifact has no single authored file, so a difference in one goes
// by its name in the package.
fn evidence_matches(root: &Path, bundle: &Bundle) -> Comparison {
    use registry_evidence::config::EVIDENCE_BUNDLE_FORMAT;
    use registry_platform_yaml::{Expect, Reader};

    let project_file = || Some(PROJECT_FILE.to_owned());
    let bytes = declared_asset(root, PROJECT_FILE, MAX_SOURCE_ARTIFACT_BYTES)?;
    let project = read_project(PROJECT_FILE, &bytes)
        .map_err(|_| project_file())?
        .value;
    if !validate_project(&project).is_empty() {
        return Err(project_file());
    }
    let scripts = evidence_assets(root, &project, bundle)?;
    let routes = evidence_routes(root, &project, bundle)?;
    let compiled = compile_with_pack_routes(&project, &scripts, &routes).map_err(|_| None)?;
    if let Some((path, _)) = compiled
        .artifacts
        .iter()
        .find(|(path, bytes)| bundle.artifact(path) != Some(bytes.as_slice()))
    {
        return Err(Some(path.clone()));
    }
    let actual = Reader::new(PROJECT_FILE)
        .read(
            bundle.artifact(PROJECT_FILE).ok_or(None)?,
            &Expect::one(&EVIDENCE_BUNDLE_FORMAT),
        )
        .map_err(|_| None)?
        .to_json_value();
    let model = compiled.model.as_object().ok_or(None)?;
    if model
        .iter()
        .any(|(key, value)| actual.get(key) != Some(value))
        || actual.get("maximumHolderBoundBatchSize") != model.get("maximumHolderBoundBatchSize")
    {
        return Err(project_file());
    }
    Ok(())
}

fn declared_asset(root: &Path, path: &str, limit: u64) -> Comparison<Vec<u8>> {
    read_asset(root, path, limit).ok_or_else(|| Some(path.to_owned()))
}

fn evidence_assets(
    root: &Path,
    project: &EvidenceProject,
    bundle: &Bundle,
) -> Comparison<BTreeMap<String, String>> {
    let mut assets = BTreeMap::new();
    let mut add = |path: &str, limit: u64| -> Comparison {
        let bytes = declared_asset(root, path, limit)?;
        let text = String::from_utf8(bytes).map_err(|_| Some(path.to_owned()))?;
        assets.insert(path.to_owned(), text);
        Ok(())
    };
    for function in project.functions.values() {
        add(&function.source, MAX_DERIVATION_BYTES)?;
    }
    for source in project.sources.values() {
        if let Some(projection) = &source.projection {
            add(&projection.source, MAX_DERIVATION_BYTES)?;
            add(&projection.schema, 256 * 1024)?;
        }
    }
    for profile in project.selector_profiles.values() {
        for field in profile.fields.values() {
            if let Some((path, _)) = field.codelist() {
                add(path, MAX_SOURCE_ARTIFACT_BYTES)?;
            }
        }
    }
    for definition in project.assertion_definitions.values() {
        for output in definition.outputs.values() {
            for path in [&output.schema, &output.codelist].into_iter().flatten() {
                add(path, MAX_SOURCE_ARTIFACT_BYTES)?;
            }
        }
        if let Some(path) = &definition.fixtures {
            let bytes = declared_asset(root, path, MAX_SOURCE_ARTIFACT_BYTES)?;
            if bundle.artifact(path) != Some(bytes.as_slice()) {
                return Err(Some(path.clone()));
            }
        }
    }
    Ok(assets)
}

fn evidence_routes(
    root: &Path,
    project: &EvidenceProject,
    bundle: &Bundle,
) -> Comparison<Vec<CheckedPackRoute>> {
    let mut routes = Vec::<CheckedPackRoute>::new();
    for (id, source) in &project.sources {
        if routes
            .iter()
            .any(|route| route.pack == source.pack && route.route == source.route)
        {
            continue;
        }
        // Reuse only the verified pack's index. The bytes supplied to the
        // compiler come from the declared project and must reproduce the bundle.
        let pack = bundle.source_pack(id.as_str()).ok_or(None)?.pack();
        let contract = pack
            .source_routes
            .get(source.route.as_str())
            .and_then(|route| route.evidence.as_ref())
            .ok_or(None)?;
        let prefix = format!("adapter-packs/{}", source.pack.id);
        let read = |name: &str| {
            declared_asset(root, &format!("{prefix}/{name}"), MAX_SOURCE_ARTIFACT_BYTES)
        };
        let pack_bytes = read("pack.yaml")?;
        let mut artifacts = BTreeMap::new();
        for reference in pack.pinned_files() {
            artifacts.insert(reference.path.clone(), read(&reference.path)?);
        }
        let schema = |path: &str| {
            artifacts
                .get(path)
                .and_then(|bytes| serde_json::from_slice(bytes).ok())
                .ok_or_else(|| Some(format!("{prefix}/{path}")))
        };
        routes.push(CheckedPackRoute {
            pack: source.pack.clone(),
            route: source.route.clone(),
            digest: sha256_uri(&pack_bytes),
            inputs_schema: schema(&contract.inputs_schema.path)?,
            facts_schema: schema(&contract.facts_schema.path)?,
            acquisition_posture: source.acquisition_posture,
            pack_bytes,
            artifacts,
        });
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_assets_are_bounded_regular_files_under_the_project() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir_all(project.join("assets")).unwrap();
        std::fs::write(project.join("assets/source"), b"test").unwrap();
        std::os::unix::fs::symlink("assets", project.join("link")).unwrap();
        assert_eq!(
            read_asset(&project, "assets/source", 4),
            Some(b"test".to_vec())
        );
        for path in ["link/source", "../project/assets/source", "/", "assets"] {
            assert!(read_asset(&project, path, 4).is_none());
        }
        assert!(read_asset(&project, "assets/source", 3).is_none());
    }

    #[test]
    fn messaging_requires_the_declared_template_bytes_even_with_the_same_manifest() {
        let project =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/messaging/examples/starter");
        let mut prepared = registry_messaging::package::load_project(&project).unwrap();
        assert_eq!(messaging_matches(&project, &prepared), Ok(()));
        let template = prepared
            .files
            .iter_mut()
            .find(|file| file.path.ends_with(".j2"))
            .unwrap();
        template.sha256 = format!("sha256:{}", "0".repeat(64));
        let path = template.path.clone();
        assert_eq!(messaging_matches(&project, &prepared), Err(Some(path)));
        // A file that only the project has is a difference too.
        let mut prepared = registry_messaging::package::load_project(&project).unwrap();
        let added = prepared.files.remove(0).path;
        assert_eq!(messaging_matches(&project, &prepared), Err(Some(added)));
    }

    #[test]
    fn unsupported_products_cannot_return_a_package_digest() {
        let posture = registry_platform_config::declared(Some("development")).unwrap();
        assert_eq!(
            verify("unknown", Path::new("."), Path::new("."), posture).err(),
            Some("unsupported product".to_owned())
        );
    }

    /// One deployment prepared from files of the repository: the declared
    /// project, and a runtime file beside the package its product serves.
    struct Prepared {
        _root: tempfile::TempDir,
        project: PathBuf,
        runtime: PathBuf,
    }

    fn copy(from: &Path, to: &Path) {
        if from.is_dir() {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let name = entry.unwrap().file_name();
                copy(&from.join(&name), &to.join(&name));
            }
        } else {
            std::fs::write(to, std::fs::read(from).unwrap()).unwrap();
        }
    }

    fn product_file(path: &str) -> String {
        let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products");
        std::fs::read_to_string(products.join(path)).unwrap()
    }

    /// The same runtime file with a database setting for development only.
    fn plaintext_database(runtime: &str) -> String {
        let changed = runtime
            .replace("  caBundleRef: secret:file/postgres-root.pem\n", "")
            .replace(
                "\ndatabase:\n",
                "\ndatabase:\n  transport: private-network-plaintext\n",
            );
        assert!(changed.contains("private-network-plaintext"));
        changed
    }

    impl Prepared {
        /// Copy `project` and the `runtime` template, with the package root
        /// moved from `/srv` to a directory the test may write.
        fn new(project: &str, runtime: &str) -> Self {
            Self::with_runtime(project, &product_file(runtime))
        }

        fn with_runtime(project: &str, runtime: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products");
            let root = tempfile::tempdir().unwrap();
            std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
            let directory = root.path().canonicalize().unwrap();
            copy(&products.join(project), &directory.join("project"));
            let package = format!("root: {}", directory.join("package").display());
            let text = runtime
                .lines()
                .map(|line| match line.split_once("root: /srv/") {
                    Some((indent, _)) => format!("{indent}{package}\n"),
                    None => format!("{line}\n"),
                })
                .collect::<String>();
            let path = directory.join("runtime.yaml");
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
            Self {
                project: directory.join("project"),
                runtime: path,
                _root: root,
            }
        }

        fn package(&self, file: &str, limits: &registry_platform_config::package::PackageLimits) {
            let bytes = std::fs::read(self.project.join(file)).unwrap();
            registry_platform_config::package::write_package(
                &self.runtime.with_file_name("package"),
                &BTreeMap::from([(file.to_owned(), bytes)]),
                None,
                limits,
                "test",
            )
            .unwrap();
        }

        fn verify(&self, product: &'static str) -> Result<Verified, String> {
            self.verify_as(product, "development")
        }

        fn verify_as(&self, product: &'static str, posture: &str) -> Result<Verified, String> {
            let posture = registry_platform_config::declared_from(Some(posture), None).unwrap();
            if product == "coordinator" {
                let workflows = std::slice::from_ref(&self.project);
                return crate::verify_coordinator(&self.runtime, workflows, posture);
            }
            verify(product, &self.project, &self.runtime, posture)
        }

        fn placement(&self, product: &'static str) -> crate::Placement {
            let project = BTreeMap::from([("one".to_owned(), self.project.clone())]);
            crate::Placement {
                runtimes: BTreeMap::from([(product, self.runtime.clone())]),
                projects: BTreeMap::from([(product, project)]),
                workflows: vec![self.project.clone()],
                ..Default::default()
            }
        }

        fn append_to_runtime(&self, more: &str) {
            let text = std::fs::read_to_string(&self.runtime).unwrap();
            std::fs::write(&self.runtime, text + more).unwrap();
        }

        fn edit_runtime(&self, from: &str, to: &str) {
            let text = std::fs::read_to_string(&self.runtime).unwrap();
            assert!(text.contains(from), "the runtime file has no {from}");
            std::fs::write(&self.runtime, text.replace(from, to)).unwrap();
        }

        /// Move the secret files from `declared` to an empty directory.
        fn create_secret_root(&self, declared: &str) {
            use std::os::unix::fs::PermissionsExt;
            let secrets = self.runtime.with_file_name("secrets");
            std::fs::create_dir(&secrets).unwrap();
            std::fs::set_permissions(&secrets, PermissionsExt::from_mode(0o700)).unwrap();
            self.edit_runtime(declared, secrets.to_str().unwrap());
        }

        fn edit(&self, file: &str, from: &str, to: &str) {
            let path = self.project.join(file);
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.contains(from), "{file} has no {from}");
            std::fs::write(path, text.replacen(from, to, 1)).unwrap();
        }
    }

    /// The refusal that names `file` as the first that differs.
    fn differs_in(file: &str) -> String {
        format!("package differs from service.yaml project: {file}")
    }

    fn ports(verified: &Verified) -> Vec<u16> {
        verified.listeners.iter().map(SocketAddr::port).collect()
    }

    #[test]
    fn scheduling_serves_only_the_declared_policy() {
        let example = "scheduling/examples/standalone-exact-time";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        prepared.package(
            "scheduling.yaml",
            &registry_scheduling::config::package_limits(),
        );
        let verified = prepared.verify("scheduling").unwrap();
        assert_eq!(ports(&verified), [8105, 9105]);
        assert!(matches!(&verified.audit, Audit::File(path)
            if path == Path::new("/var/lib/registry-scheduling/audit.ndjson")));
        assert_eq!(verified.stop_within, Some(Duration::from_secs(35)));
        // A comment changes no meaning, and still was not reviewed.
        prepared.edit("scheduling.yaml", "\n", "\n# changed\n");
        assert_eq!(
            prepared.verify("scheduling").err().unwrap(),
            differs_in("scheduling.yaml")
        );
    }

    #[test]
    fn documents_serves_only_the_declared_policies_and_waits_for_its_transfers() {
        let example = "documents/examples/starter";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        prepared.package(
            "documents.yaml",
            &registry_documents::package::package_limits(),
        );
        let verified = prepared.verify("documents").unwrap();
        assert_eq!(ports(&verified), [8116, 9116]);
        assert!(matches!(verified.audit, Audit::File(_)));
        assert_eq!(verified.stop_within, Some(Duration::from_secs(60 + 16 * 8)));
        prepared.edit("documents.yaml", "\n", "\n# changed\n");
        assert_eq!(
            prepared.verify("documents").err().unwrap(),
            differs_in("documents.yaml")
        );
    }

    const DISCOVERY_MAPPING: &str = "mappingId: urn:example:mapping\n\
         mappingAuthorityId: urn:example:authority\nrequirementId: urn:example:requirement\n\
         jurisdiction: urn:example:jurisdiction\nalternatives:\n  \
         - evidenceTypeListId: urn:example:list\n    \
         evidenceTypeIds:\n      - urn:example:evidence-type\n";

    fn discovery(bind: &str) -> Prepared {
        let fixture = "discovery/fixtures/project";
        let runtime =
            product_file(&format!("{fixture}/runtime.yaml")).replace("127.0.0.1:8080", bind);
        assert!(runtime.contains(bind));
        let prepared = Prepared::with_runtime(fixture, &runtime);
        prepared.package(
            "discovery-index.json",
            &registry_discovery::package_limits(),
        );
        // What the checked-in index was built from.
        std::fs::write(
            prepared.project.join("origins.yaml"),
            "origins:\n  origin-a:\n    catalogUrl: https://provider.example/catalog.jsonld\n    \
             profile: registry-discovery-v1\n  off:\n    catalogUrl: https://off.example/c\n    \
             profile: dcat-jsonld\n    enabled: false\n",
        )
        .unwrap();
        let mapping = "mappings/adult-status.yaml";
        std::fs::write(prepared.project.join(mapping), DISCOVERY_MAPPING).unwrap();
        prepared
    }

    #[test]
    fn discovery_serves_only_an_index_of_the_declared_origins_and_mappings() {
        let prepared = discovery("127.0.0.1:8080");
        let mapping = "mappings/adult-status.yaml";
        let verified = prepared.verify("discovery").unwrap();
        assert_eq!(ports(&verified), [8080]);
        assert!(matches!(verified.audit, Audit::Absent));
        assert_eq!(verified.stop_within, Some(Duration::from_secs(10)));
        for (file, from, to) in [
            (
                "origins.yaml",
                "catalogUrl: https://",
                "catalogUrl: https://other.",
            ),
            ("origins.yaml", "registry-discovery-v1", "dcat-jsonld"),
            (mapping, "requirementId: ", "requirementId: urn:other:"),
            (mapping, "      - ", "      - urn:other:"),
        ] {
            let original = std::fs::read(prepared.project.join(file)).unwrap();
            prepared.edit(file, from, to);
            let refusal = prepared.verify("discovery").err();
            let named = file.split('/').next().unwrap();
            assert_eq!(refusal, Some(differs_in(named)), "{to}");
            std::fs::write(prepared.project.join(file), original).unwrap();
        }
        assert!(prepared.verify("discovery").is_ok());
        std::fs::remove_file(prepared.project.join(mapping)).unwrap();
        assert_eq!(
            prepared.verify("discovery").err().unwrap(),
            differs_in("mappings")
        );
    }

    const UNUSED_DATABASE: &str = "database:\n  runtimeUrlRef: secret:file/runtime-url\n  \
         migrationUrlRef: secret:file/migration-url\n";

    fn adapter() -> Prepared {
        let example = "adapter/examples/opencrvs-events";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter");
        copy(&products.join("packs/opencrvs-events"), &prepared.project);
        copy(
            &products.join("profiles/breg-records/profile.yaml"),
            &prepared.project.join("profile.yaml"),
        );
        prepared
    }

    #[test]
    fn adapter_serves_the_declared_project_and_notices_a_change() {
        let prepared = adapter();
        let verified = prepared.verify("adapter").unwrap();
        assert_eq!(ports(&verified), [8080]);
        assert!(matches!(verified.audit, Audit::File(_)));
        assert_eq!(verified.stop_within, Some(Duration::from_secs(65)));
        prepared.edit("project.yaml", "\n", "\n# changed\n");
        let changed = prepared.verify("adapter").unwrap();
        assert_ne!(changed.package, verified.package);
    }

    #[test]
    fn a_runtime_prepared_for_payments_is_refused() {
        let prepared = adapter();
        prepared.append_to_runtime(UNUSED_DATABASE);
        let refusal = prepared.verify("adapter").err().unwrap();
        assert!(
            refusal.contains("adapter serve --payments-config"),
            "{refusal}"
        );
    }

    /// The policy names one issuer of its own and no context provider.
    fn casework() -> Prepared {
        let runtime = product_file("casework/examples/canonical-review/runtime.example.yaml");
        let (runtime, _) = runtime.split_once("contextProviders:").unwrap();
        let runtime = runtime.replace(
            "https://identity.example.test/realms/registry",
            "https://identity.standalone.example.test",
        );
        Prepared::with_runtime(
            "casework/examples/standalone-decision",
            &format!("{runtime}contextProviders: {{}}\n"),
        )
    }

    #[test]
    fn casework_serves_only_the_declared_policy() {
        let prepared = casework();
        prepared.package("casework.yaml", &registry_casework::package_limits());
        let verified = prepared.verify("casework").unwrap();
        assert_eq!(ports(&verified), [8100]);
        assert!(matches!(verified.member, Member::Casework(_)));
        prepared.edit("casework.yaml", "\n", "\n# changed\n");
        assert_eq!(
            prepared.verify("casework").err().unwrap(),
            differs_in("casework.yaml")
        );
    }

    /// The example workflow with a runtime file that names no package yet.
    fn delayed_follow_up() -> Prepared {
        let examples = "coordinator/examples";
        let runtime = product_file(&format!("{examples}/single-flow-runtime.yaml"))
            .replace("/opt/registry-coordinator/package", "/srv/package");
        Prepared::with_runtime(&format!("{examples}/delayed-follow-up"), &runtime)
    }

    /// The digest of a package that a runtime file does not name yet.
    fn no_package() -> String {
        format!("sha256:{}", "0".repeat(64))
    }

    #[test]
    fn coordinator_serves_only_the_declared_workflow() {
        let prepared = delayed_follow_up();
        let digest = registry_coordinator::deployment::package(
            &prepared.project,
            &prepared.runtime.with_file_name("package"),
        )
        .unwrap();
        prepared.edit_runtime(&no_package(), &digest);
        let verified = prepared.verify("coordinator").unwrap();
        assert_eq!(ports(&verified), [8108]);
        assert!(matches!(verified.member, Member::Coordinator(_)));
        assert_eq!(verified.stop_within, Some(Duration::from_secs(15)));
        // An outside service may answer later, so the process waits longer.
        let text = std::fs::read_to_string(&prepared.runtime).unwrap();
        let outside = "\nconnections:\n  directory:\n    type: external-http\n    \
             baseUrl: https://directory.example.org\n    paths: [offices]\n    \
             responseSchema: {type: object}\n    authorization:\n      \
             tokenEndpoint: https://issuer.example.org/oauth/token\n      \
             clientAssertionAudience: https://issuer.example.org\n      \
             clientId: coordinator-directory\n      signingKeyRef: secret:file/directory-jwk\n      \
             resource: urn:example:directory\n      scopes: [directory:read]\n";
        std::fs::write(
            &prepared.runtime,
            text.replacen("\nconnections:\n", outside, 1),
        )
        .unwrap();
        let verified = prepared.verify("coordinator").unwrap();
        assert_eq!(verified.stop_within, Some(Duration::from_secs(21)));
        prepared.edit(
            "workflow.yaml",
            "deadlineSeconds: 2592000",
            "deadlineSeconds: 2591999",
        );
        assert_eq!(
            prepared.verify("coordinator").err().unwrap(),
            "workflows differ from service.yaml: delayed-follow-up"
        );
        let twice = [prepared.project.clone(), prepared.project.clone()];
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        assert_eq!(
            crate::verify_coordinator(&prepared.runtime, &twice, posture)
                .err()
                .unwrap(),
            "workflows differ from service.yaml: delayed-follow-up"
        );
    }

    /// A rule for new packages must not stop the service of an installed one,
    /// because its cases are open.
    #[test]
    fn an_installed_workflow_is_served_although_a_new_package_of_it_is_refused() {
        let prepared = delayed_follow_up();
        prepared.edit(
            "workflow.yaml",
            "  input:\n    typeRef: workflow-input\n  deadline",
            "  input:\n    type: object\n    additionalProperties: false\n    \
             required: [applicationId, sendAfter]\n    properties:\n      \
             applicationId: {type: string, format: uuid, pattern: '^[0-9a-f]'}\n      \
             sendAfter: {type: string, format: date-time}\n  deadline",
        );
        let accepted = prepared.runtime.with_file_name("accepted");
        registry_coordinator::deployment::package(&prepared.project, &accepted).unwrap();
        let slow = ("^[0-9a-f]", r"^\b");
        prepared.edit("workflow.yaml", slow.0, slow.1);
        let refused = registry_coordinator::deployment::package(
            &prepared.project,
            &prepared.runtime.with_file_name("refused"),
        );
        assert_eq!(
            refused.unwrap_err().code,
            "coordinator.definition.slow-check"
        );

        // The same workflow, installed before the rule.
        let definition = std::fs::read_to_string(accepted.join("definition.json")).unwrap();
        assert_eq!(definition.matches(slow.0).count(), 1);
        let definition = definition.replace(slow.0, &slow.1.replace('\\', r"\\"));
        let limits = registry_platform_config::package::PackageLimits {
            max_files: 3,
            max_file_bytes: 1 << 20,
            max_total_bytes: 1 << 20,
            max_depth: 1,
            max_path_bytes: 64,
        };
        let package = registry_platform_config::package::write_package(
            &prepared.runtime.with_file_name("package"),
            &BTreeMap::from([("definition.json".to_owned(), definition.into_bytes())]),
            None,
            &limits,
            "test",
        )
        .unwrap();
        prepared.edit_runtime(&no_package(), package.digest());
        assert_eq!(ports(&prepared.verify("coordinator").unwrap()), [8108]);

        // It is still the installed package that has to match.
        for (from, to) in [
            ("deadlineSeconds: 2592000", "deadlineSeconds: 2591999"),
            ("deadlineSeconds: 2591999", "deadlineSeconds: 2592000"),
        ] {
            prepared.edit("workflow.yaml", from, to);
            let differs = "workflows differ from service.yaml: delayed-follow-up";
            let expected = to.ends_with("99").then_some(differs);
            assert_eq!(prepared.verify("coordinator").err().as_deref(), expected);
        }
    }

    /// The authored files of a register, and the package made of them.
    fn breg_project() -> (
        [(&'static str, Vec<u8>); 3],
        registry_breg::package::PreparedPackage,
    ) {
        use registry_breg::{
            compiler::module_digest,
            contract::parse_module_yaml,
            package::{
                prepare_package, PackageBuildRequest, PackageMigrationPlanInput,
                PackageModuleSource, PackageSourceFile,
            },
        };
        let module = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{"neutral-record":{"primaryDataset":"neutral-registry","route":"neutral-records","mutationMode":"create-only","fields":[{"id":"code","type":"string","maximumLength":8,"classification":"internal"}],"accessProfiles":{"reader":{"principalClaim":"principal","operations":["get","list"],"readableFields":["code"],"requiredScopes":"unrestricted","rowBoundaries":"unrestricted"}}}}}"#;
        let digest = module_digest(&parse_module_yaml(module).unwrap());
        let registry = format!(
            r#"{{"datasets":{{"neutral-registry":{{}}}},"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"neutral-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test"}},"package":{{"sourceRevision":"test"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"internal","catalog":{{"baseUrl":"https://package.example.test","title":"Neutral Registry Catalog","publisher":{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}}},"authorities":[{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}],"publicServices":[{{"id":"neutral-registry-service","title":"Neutral Registry Catalog","competentAuthority":"neutral-registry-authority"}}],"datasets":[{{"id":"neutral-registry","title":"Neutral Registry Dataset","owner":"Package Test Publisher","status":"active"}}],"dataServices":[{{"id":"neutral-registry-data-service","title":"Neutral Registry Catalog","endpointUrl":"https://package.example.test","servesDatasets":["neutral-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
        );
        let journeys = "apiVersion: id.registrystack.org/formats/breg/journeys/v1\n\
             kind: BRegJourneys\njourneys:\n  - id: neutral-record-list\n    steps:\n      \
             - id: list-neutral-records\n        entity: neutral-record\n        \
             accessProfile: reader\n        claims: {principal: package-reader}\n        \
             request: {type: list}\n        \
             expect: {outcome: success, status: 200, count: 0}\n";
        let files = [
            ("registry.yaml", registry.into_bytes()),
            ("modules/core/module.yaml", module.to_vec()),
            ("tests/journeys.yaml", journeys.as_bytes().to_vec()),
        ];
        let source = |path: &str, bytes: &[u8]| PackageSourceFile {
            path: path.to_owned(),
            bytes: bytes.to_vec(),
        };
        let package = prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "test".to_owned(),
            schema_fingerprint: format!("sha256:{}", "01".repeat(32)),
            project: source("source/registry.yaml", &files[0].1),
            modules: vec![PackageModuleSource {
                id: "core".to_owned(),
                path: "source/modules/core/module.yaml".to_owned(),
                bytes: module.to_vec(),
                assets: Vec::new(),
            }],
            fixture_journeys: source("tests/journeys.yaml", &files[2].1),
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .unwrap();
        (files, package)
    }

    fn write_all(root: &Path, files: &[(&str, Vec<u8>)]) {
        for (path, bytes) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }

    #[test]
    fn breg_requires_every_captured_input_of_the_declared_project() {
        let (files, package) = breg_project();
        let project = tempfile::tempdir().unwrap();
        write_all(project.path(), &files);
        assert_eq!(breg_matches(project.path(), package.manifest()), Ok(()));
        for (path, bytes) in &files {
            let changed = [&bytes[..], b"\n"].concat();
            std::fs::write(project.path().join(path), changed).unwrap();
            assert_eq!(
                breg_matches(project.path(), package.manifest()),
                Err(Some((*path).to_owned()))
            );
            std::fs::write(project.path().join(path), bytes).unwrap();
        }
        assert_eq!(breg_matches(project.path(), package.manifest()), Ok(()));
    }

    /// The loader takes only files that nobody can write.
    fn set_modes(path: &Path, directory: u32, file: u32) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if path.is_dir() { directory } else { file };
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode | 0o700)).unwrap();
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                set_modes(&entry.unwrap().path(), directory, file);
            }
        }
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    }

    /// An authored project and the bundle that `evidencectl package` made of it.
    fn evidence() -> Prepared {
        let deployment =
            "evidence/reference/request-adapter/deployment-projects/public-check-evidence";
        let runtime = product_file(&format!("{deployment}/runtime.yaml"))
            .replace("/etc/registry-evidence/bundle", "/srv/package");
        let prepared = Prepared::with_runtime("evidence/examples/public-check", &runtime);
        let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products");
        let package = prepared.runtime.with_file_name("package");
        copy(&products.join(deployment).join("bundle"), &package);
        set_modes(&package, 0o555, 0o444);
        set_modes(&prepared.runtime, 0o555, 0o444);
        prepared
    }

    #[test]
    fn evidence_requires_the_declared_definitions_and_functions() {
        let prepared = evidence();
        let package = prepared.runtime.with_file_name("package");
        let bundle = Bundle::load(&package).unwrap();
        // So that the temporary directory can be removed.
        set_modes(&package, 0o755, 0o644);
        assert_eq!(evidence_matches(&prepared.project, &bundle), Ok(()));
        for (file, from, to) in [
            (
                "evidence.yaml",
                "validitySeconds: 300",
                "validitySeconds: 301",
            ),
            (
                "functions/derive-certificate-check.rhai",
                "fn derive(",
                "// changed\nfn derive(",
            ),
            ("fixtures/certificate-status.yaml", "\n", "\n# changed\n"),
        ] {
            let original = std::fs::read(prepared.project.join(file)).unwrap();
            prepared.edit(file, from, to);
            let named = evidence_matches(&prepared.project, &bundle)
                .unwrap_err()
                .unwrap();
            // The package holds a function as the derivation compiled from it.
            if file.starts_with("functions/") {
                assert!(named.starts_with("derivations/"), "{named}");
                assert!(bundle.artifact(&named).is_some(), "{named}");
            } else {
                assert_eq!(named, file);
            }
            std::fs::write(prepared.project.join(file), original).unwrap();
        }
        let schema = "adapter-packs/synthetic-register/schemas/inputs.json";
        std::fs::remove_file(prepared.project.join(schema)).unwrap();
        assert_eq!(
            evidence_matches(&prepared.project, &bundle),
            Err(Some(schema.to_owned()))
        );
    }

    #[test]
    fn production_refuses_a_development_setting_of_every_product() {
        let database = "platform.posture.database-private-plaintext";
        let example = |project: &str, runtime: &str| {
            Prepared::with_runtime(project, &plaintext_database(&product_file(runtime)))
        };
        let with_adapter_database = adapter();
        with_adapter_database
            .append_to_runtime(&plaintext_database(&format!("\n{UNUSED_DATABASE}")));
        let with_casework_database = casework();
        let text = std::fs::read_to_string(&with_casework_database.runtime).unwrap();
        std::fs::write(&with_casework_database.runtime, plaintext_database(&text)).unwrap();

        let discovery = "discovery/fixtures/project";
        let looped = Prepared::new(discovery, &format!("{discovery}/runtime.yaml"));
        let path = looped.project.join("discovery-index.json");
        let mut index = registry_discovery::load_index(&path).unwrap();
        index.services[0].endpoint_url = "http://127.0.0.1/evidence".to_owned();
        index.catalog_revision = registry_discovery::catalog_revision(&index.services).unwrap();
        let bytes = registry_discovery::canonical_index_bytes(&index).unwrap();
        std::fs::write(&path, bytes).unwrap();
        looped.package(
            "discovery-index.json",
            &registry_discovery::package_limits(),
        );
        std::fs::write(
            looped.project.join("origins.yaml"),
            "origins:\n  origin-a:\n    catalogUrl: https://provider.example/catalog.jsonld\n    \
             profile: registry-discovery-v1\n",
        )
        .unwrap();
        std::fs::write(
            looped.project.join("mappings/adult-status.yaml"),
            DISCOVERY_MAPPING,
        )
        .unwrap();

        let cases = [
            (
                "breg",
                example(
                    "breg/examples/minimal",
                    "breg/examples/minimal/runtime.example.yaml",
                ),
                database,
            ),
            ("casework", with_casework_database, database),
            (
                "coordinator",
                example(
                    "coordinator/examples/delayed-follow-up",
                    "coordinator/examples/single-flow-runtime.yaml",
                ),
                database,
            ),
            (
                "messaging",
                example(
                    "messaging/examples/starter",
                    "messaging/examples/starter/runtime.example.yaml",
                ),
                database,
            ),
            ("evidence", evidence(), "evidence.posture.local-assurance"),
            (
                "scheduling",
                example(
                    "scheduling/examples/standalone-exact-time",
                    "scheduling/examples/standalone-exact-time/runtime.example.yaml",
                ),
                database,
            ),
            (
                "documents",
                example(
                    "documents/examples/starter",
                    "documents/examples/starter/runtime.example.yaml",
                ),
                database,
            ),
            (
                "discovery",
                looped,
                "discovery.posture.loopback-catalog-url",
            ),
            ("adapter", with_adapter_database, database),
        ];
        assert_eq!(cases.len(), crate::PRODUCTS.len());
        for (product, prepared, code) in cases {
            let production = prepared.verify_as(product, "production").err().unwrap();
            assert!(production.contains(code), "{product}: {production}");
            // Development gets past the setting, most to a package that is
            // not there.
            let development = prepared.verify(product).err().unwrap_or_default();
            assert!(!development.contains(code), "{product}: {development}");
            if product == "evidence" {
                set_modes(&prepared.runtime.with_file_name("package"), 0o755, 0o644);
            }
        }
    }

    #[test]
    fn a_restart_takes_another_reviewed_package_and_no_other_runtime_file() {
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        let example = "scheduling/examples/standalone-exact-time";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        let limits = registry_scheduling::config::package_limits();
        prepared.package("scheduling.yaml", &limits);
        let placement = prepared.placement("scheduling");
        let first = crate::check("scheduling", &placement, posture).unwrap();
        let again = || {
            let (runtime, package) = (&first.runtime_digest, &first.verified.package);
            crate::check_again("scheduling", &placement, posture, runtime, package)
        };
        assert!(matches!(again(), Ok(Member::Scheduling(_))));

        prepared.edit("scheduling.yaml", "\n", "\n# changed\n");
        assert_eq!(again().err().unwrap(), differs_in("scheduling.yaml"));
        std::fs::remove_dir_all(prepared.runtime.with_file_name("package")).unwrap();
        prepared.package("scheduling.yaml", &limits);
        let Ok(Member::Scheduling(inputs)) = again() else {
            panic!("a package that matches its project was refused");
        };
        // It serves what was verified, not what the first start had.
        assert_ne!(inputs.package_digest(), first.verified.package);

        prepared.append_to_runtime("# changed\n");
        let refusal = again().err().unwrap();
        assert!(
            refusal.contains("runtime.yaml changed after the host checked it"),
            "{refusal}"
        );
    }

    fn is_held(member: &Member) -> bool {
        match member {
            Member::Register(inputs) => inputs.sending_held(),
            Member::Casework(inputs) => inputs.sending_held(),
            Member::Coordinator(inputs) => inputs.sending_held(),
            Member::Messaging(inputs) => inputs.sending_held(),
            Member::Scheduling(inputs) => inputs.sending_held(),
            Member::Documents(inputs) => inputs.sending_held(),
            _ => false,
        }
    }

    fn scheduling() -> Prepared {
        let example = "scheduling/examples/standalone-exact-time";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        let limits = registry_scheduling::config::package_limits();
        prepared.package("scheduling.yaml", &limits);
        prepared
    }

    fn messaging(api: &str, metrics: &str) -> Prepared {
        let example = "messaging/examples/starter";
        let runtime = product_file(&format!("{example}/runtime.example.yaml"))
            .replace("127.0.0.1:8107", api)
            .replace("127.0.0.1:9107", metrics);
        let prepared = Prepared::with_runtime(example, &runtime);
        let package = prepared.runtime.with_file_name("package");
        std::fs::create_dir(&package).unwrap();
        for part in ["messaging.yaml", "providers", "templates"] {
            copy(&prepared.project.join(part), &package.join(part));
        }
        let limits = Default::default();
        registry_platform_config::package::write_sum_file(&package, None, &limits, "test").unwrap();
        prepared
    }

    fn documents() -> Prepared {
        let example = "documents/examples/starter";
        let prepared = Prepared::new(example, &format!("{example}/runtime.example.yaml"));
        let limits = registry_documents::package::package_limits();
        prepared.package("documents.yaml", &limits);
        prepared
    }

    /// A held product is held at its first start and at the start after a
    /// failure, which loads its files again.
    #[test]
    fn a_held_product_stays_held_when_it_is_started_again() {
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        let casework = casework();
        casework.package("casework.yaml", &registry_casework::package_limits());
        for (product, prepared) in [
            ("breg", breg()),
            ("casework", casework),
            ("coordinator", coordinator()),
            ("messaging", messaging("127.0.0.1:8107", "127.0.0.1:9107")),
            ("scheduling", scheduling()),
            ("documents", documents()),
        ] {
            for held in [true, false] {
                let mut placement = prepared.placement(product);
                if held {
                    placement.held.insert(product);
                }
                let checked = crate::check(product, &placement, posture).unwrap();
                let reviewed = (checked.runtime_digest, checked.verified.package);
                let start =
                    |first| crate::next_start(product, first, &placement, posture, &reviewed);
                let first = start(Some(checked.verified.member)).unwrap();
                assert_eq!(is_held(&first), held, "{product}");
                assert_eq!(is_held(&start(None).unwrap()), held, "{product} again");
            }
        }
    }

    /// The table that admits a name and the match that holds it agree, for
    /// every product.
    #[tokio::test]
    async fn every_product_that_can_be_named_for_a_hold_is_held() {
        let casework = casework();
        casework.package("casework.yaml", &registry_casework::package_limits());
        let members = [
            ("breg", breg()),
            ("casework", casework),
            ("coordinator", coordinator()),
            ("messaging", messaging("127.0.0.1:8107", "127.0.0.1:9107")),
            ("scheduling", scheduling()),
            ("documents", documents()),
        ];
        assert_eq!(members.each_ref().map(|(name, _)| *name), crate::SENDING);
        for (product, prepared) in members {
            let member = prepared.verify(product).unwrap().member;
            assert!(is_held(&member.without_sending().unwrap()), "{product}");
        }
    }

    #[test]
    fn an_inspection_reports_a_coordinator_that_starts_held() {
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        let prepared = coordinator();
        let journal = prepared.runtime.with_file_name("audit.jsonl");
        prepared.edit_runtime(
            "/var/lib/registry-coordinator/audit.jsonl",
            journal.to_str().unwrap(),
        );
        for held in [&[][..], &["coordinator"]] {
            let mut placement = prepared.placement("coordinator");
            placement.held.extend(held);
            let (report, ..) = crate::inspect(&placement, posture).unwrap();
            assert_eq!(report["restoreHold"], serde_json::json!(held));
            assert_eq!(report["sendingBesideHold"], serde_json::json!([]));
        }
    }

    /// Evidence with a status ledger, whose provider has the HTTPS origin that
    /// such a ledger needs.
    fn evidence_with_status() -> Prepared {
        let prepared = evidence();
        let package = prepared.runtime.with_file_name("package");
        set_modes(&package, 0o755, 0o644);
        let bundle = package.join("evidence.yaml");
        let text = std::fs::read_to_string(&bundle).unwrap();
        let provider = "providerId: urn:example:provider:certificate-check";
        assert!(text.contains(provider));
        let text = text.replace(provider, "providerId: https://evidence.example.test");
        std::fs::write(&bundle, text).unwrap();
        std::fs::remove_file(package.join("SHA256SUMS")).unwrap();
        let limits = registry_evidence::bundle::evidence_package_limits();
        registry_platform_config::package::write_sum_file(&package, None, &limits, "test").unwrap();
        set_modes(&package, 0o555, 0o444);
        set_modes(&prepared.runtime, 0o755, 0o644);
        prepared.append_to_runtime(
            "credentialStatus:\n  database:\n    \
             runtimeUrlRef: secret:file/status-runtime-url\n    \
             migrationUrlRef: secret:file/status-migration-url\n    \
             transport: loopback-plaintext\n  pseudonymKeys:\n    \
             current: {version: 1, keyRef: secret:file/status-pseudonym-key}\n  \
             holderDigestKeys:\n    \
             current: {version: 1, keyRef: secret:file/status-holder-digest-key}\n",
        );
        set_modes(&prepared.runtime, 0o555, 0o444);
        prepared
    }

    #[tokio::test]
    async fn a_hold_is_refused_beside_an_evidence_that_publishes_credential_status() {
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        let plain = activated(evidence()).await;
        let with_status = activated(evidence_with_status()).await;
        // Their audit directories do not exist, which is refused only after
        // the hold was looked at.
        let refusal = |prepared: &Prepared, held: bool| {
            let mut placement = prepared.placement("evidence");
            if held {
                placement.held.insert("messaging");
            }
            crate::inspect(&placement, posture).err().unwrap()
        };
        let refused = refusal(&with_status, true);
        assert!(
            refused.starts_with("evidence: it publishes credential status"),
            "{refused}"
        );
        assert!(refused.contains("--only"), "{refused}");
        for other in [refusal(&with_status, false), refusal(&plain, true)] {
            assert!(other.contains("audit file"), "{other}");
        }
        for prepared in [plain, with_status] {
            set_modes(&prepared.runtime.with_file_name("package"), 0o755, 0o644);
        }
    }

    /// A register whose database secret is not there.
    fn breg() -> Prepared {
        let example = "breg/examples/minimal";
        let runtime = product_file(&format!("{example}/runtime.example.yaml"))
            .replace("/var/lib/breg/package", "/srv/package")
            .replace(
                "secretProviders:\n",
                "secretProviders:\n  environment: {}\n",
            )
            .replace(
                "secret:file/runtime-database-url",
                "secret:env/REGISTRY_COMPACT_TEST_ABSENT",
            );
        assert!(runtime.contains("REGISTRY_COMPACT_TEST_ABSENT"));
        let prepared = Prepared::with_runtime(example, &runtime);
        prepared.create_secret_root("/var/lib/breg/secrets");
        std::fs::remove_dir_all(&prepared.project).unwrap();
        let (files, package) = breg_project();
        write_all(&prepared.project, &files);
        package
            .publish_to_directory(&prepared.runtime.with_file_name("package"))
            .unwrap();
        prepared
    }

    /// This Evidence with its authority activated. Its audit key is not there.
    async fn activated(prepared: Prepared) -> Prepared {
        use registry_evidence::{audit::EvidenceAuditLog, authority::AuthorityDocument};
        let package = prepared.runtime.with_file_name("package");
        let authority = prepared.runtime.with_file_name("authority");
        // Its store refuses a directory that a group may write, whatever the
        // umask of the test is.
        std::fs::create_dir(&authority).unwrap();
        set_modes(&authority, 0o700, 0o600);
        set_modes(&prepared.runtime, 0o755, 0o644);
        prepared.create_secret_root("/run/secrets/registry-evidence");
        prepared.edit_runtime(
            "/var/lib/registry-evidence/authority",
            authority.to_str().unwrap(),
        );
        set_modes(&prepared.runtime, 0o555, 0o444);
        let document = product_file(
            "evidence/reference/request-adapter/deployment-projects/public-check-evidence/\
             compiled-authority.yaml",
        );
        let document =
            AuthorityDocument::parse("compiled-authority.yaml", document.as_bytes()).unwrap();
        let journal = prepared.runtime.with_file_name("activation.jsonl");
        let audit = EvidenceAuditLog::initialize(
            AuditDestination::File(registry_platform_audit::FileDestination::new(journal).unwrap()),
            vec![7; 32],
            1,
            registry_platform_config::Posture::Development,
        )
        .await
        .unwrap();
        Bundle::load(&package)
            .unwrap()
            .activate_target_authority(&authority, "public-check", &document, None, &audit)
            .await
            .unwrap();
        prepared
    }

    /// A Coordinator that takes its issuer's keys from a secret that is not
    /// there, so that it asks no issuer.
    fn coordinator() -> Prepared {
        let prepared = delayed_follow_up();
        prepared.edit_runtime(
            "type: discovery",
            "type: static\n          documentRef: secret:file/issuer-jwks.json",
        );
        let digest = registry_coordinator::deployment::package(
            &prepared.project,
            &prepared.runtime.with_file_name("package"),
        )
        .unwrap();
        prepared.edit_runtime(&no_package(), &digest);
        prepared
    }

    /// Each of these fails on a secret that is not there, or on a port that is
    /// taken, which comes after its runtime file and package. Both are gone by
    /// then.
    #[tokio::test]
    async fn a_product_serves_what_was_verified_without_reading_it_again() {
        let ephemeral = || {
            let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            unused.local_addr().unwrap()
        };
        let casework = casework();
        casework.package("casework.yaml", &registry_casework::package_limits());
        let messaging = messaging(&ephemeral().to_string(), &ephemeral().to_string());
        // Discovery needs no secret.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let discovery = discovery(&taken.local_addr().unwrap().to_string());
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        for (product, prepared) in [
            ("scheduling", scheduling()),
            ("casework", casework),
            ("messaging", messaging),
            ("documents", documents()),
            ("discovery", discovery),
            ("adapter", adapter()),
            ("breg", breg()),
            ("evidence", activated(evidence()).await),
            ("coordinator", coordinator()),
        ] {
            let placement = std::sync::Arc::new(prepared.placement(product));
            let mut checked = crate::check(product, &placement, posture).unwrap();
            // Where the host looks for an answer. No product gets that far.
            checked.verified.listeners = vec![ephemeral()];
            // The Adapter serves its project and has no package.
            let served = match product {
                "adapter" => prepared.project.clone(),
                _ => prepared.runtime.with_file_name("package"),
            };
            set_modes(&served, 0o755, 0o644);
            std::fs::remove_dir_all(served).unwrap();
            std::fs::remove_file(&prepared.runtime).unwrap();
            let mut member = crate::member(product, checked, placement, posture, 1);
            let (_stop, stopping) = tokio::sync::watch::channel(false);
            let first = (member.start)(stopping.clone()).ended.await;
            let first = first.result.unwrap_err();
            // Evidence names its runtime file with every refusal, so there the
            // cause has to be the missing key itself.
            let expected = match product {
                "evidence" => first.starts_with("runtime audit initialization failed"),
                _ => !first.contains("package") && !first.contains("runtime.yaml"),
            };
            assert!(expected, "{product}: {first}");
            // Only a restart verifies again, and finds nothing to verify.
            let again = (member.start)(stopping).ended.await.result.unwrap_err();
            assert!(again.contains("runtime.yaml"), "{product}: {again}");
        }
    }

    #[test]
    fn a_restart_refuses_an_adapter_project_that_changed() {
        let posture = registry_platform_config::declared_from(Some("development"), None).unwrap();
        let prepared = adapter();
        let placement = prepared.placement("adapter");
        let first = crate::check("adapter", &placement, posture).unwrap();
        prepared.edit("project.yaml", "\n", "\n# changed\n");
        let (runtime, package) = (&first.runtime_digest, &first.verified.package);
        let again = crate::check_again("adapter", &placement, posture, runtime, package);
        assert!(again.err().unwrap().contains("its project changed"));
    }

    #[test]
    fn a_rewritten_runtime_file_is_told_apart_even_with_the_same_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("runtime.yaml");
        std::fs::write(&path, "same").unwrap();
        let before = crate::identity(&path).unwrap();
        assert!(crate::identity(&path).unwrap() == before);
        // Longer than the clock tick that stamps the file.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&path, "same").unwrap();
        assert!(crate::identity(&path).unwrap() != before);
    }

    #[test]
    fn evidence_directives_are_refused_with_the_reason() {
        for (value, level) in [
            (None, LevelFilter::INFO),
            (Some("info"), LevelFilter::INFO),
            (Some("warn"), LevelFilter::WARN),
            (Some("error"), LevelFilter::ERROR),
        ] {
            assert_eq!(evidence_log_level(value), Ok(level));
        }
        for value in ["debug", "info,hyper=trace", ""] {
            let refusal = evidence_log_level(Some(value)).unwrap_err();
            assert!(refusal.contains("the contents of requests"), "{refusal}");
            assert!(refusal.contains("one of error, warn, info"), "{refusal}");
        }
    }

    #[test]
    fn a_level_that_is_not_unicode_is_still_set() {
        use std::os::unix::ffi::OsStringExt;
        let level = Some(as_text(std::ffi::OsString::from_vec(b"warn\xff".to_vec())));
        let refused =
            registry_breg::startup::select_operational_log_level(level.as_deref(), "info");
        assert!(refused.is_err());
    }
}
