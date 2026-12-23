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
    collections::BTreeMap,
    fs::File,
    io::Read,
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tracing_subscriber::filter::LevelFilter;

// BReg and Evidence accept their verified values directly. A second load can
// retain large temporary allocations and would reopen the reviewed package.
pub(super) enum Member {
    Register(Box<registry_breg::startup::StartupInputs>),
    Evidence(Box<registry_evidence::bundle::DeploymentInputs>),
    FromPath(PathBuf),
}

/// What one product's own loader accepted. Placement reads the decoded
/// configuration, so an expression such as `${VAR}` has its value here.
pub(super) struct Verified {
    pub package: String,
    /// The API listener, then the metrics listener if there is one.
    pub listeners: Vec<SocketAddr>,
    /// The audit file, or none for standard output.
    pub audit: Option<PathBuf>,
    /// The longest the product takes to end after a stop request.
    pub stop_within: Duration,
    /// The level the product's own server would log at.
    pub log_level: LevelFilter,
    pub member: Member,
}

/// The value of a product's log level variable, if it is set.
fn log_variable(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The drain Casework grants its requests and workers.
const CASEWORK_STOP: Duration = Duration::from_secs(30);
/// Messaging finishes the sends in flight: at most sixty seconds for one
/// attempt, then its overrun and the record of its outcome.
const MESSAGING_STOP: Duration = Duration::from_secs(65);

/// Load one product as its own server does, under the declared posture, and
/// match its package to the project. A refusal is the product's own text.
pub(super) fn verify(
    product: &'static str,
    project: &Path,
    runtime: &Path,
    posture: DeclaredPosture,
) -> Result<Verified, String> {
    let differs = || "package differs from service.yaml project".to_owned();
    match product {
        "breg" => {
            use registry_breg::startup::{select_operational_log_level, StartupInputs};
            let inputs = StartupInputs::load(runtime, posture)
                .map_err(|error| refusal::breg(error, runtime))?;
            let package = inputs.package();
            if !breg_matches(project, package.manifest()) {
                return Err(differs());
            }
            let config = inputs.config();
            Ok(Verified {
                package: package.package_digest().to_owned(),
                listeners: std::iter::once(config.listener().bind())
                    .chain(config.metrics_listener().map(|metrics| metrics.bind()))
                    .collect(),
                audit: match config.audit().destination() {
                    AuditDestination::File(file) => Some(file.path().to_owned()),
                    AuditDestination::Stdout | AuditDestination::Stderr => None,
                },
                stop_within: config.operational_timeouts().shutdown_grace,
                log_level: select_operational_log_level(
                    log_variable("BREG_LOG").as_deref(),
                    config.log_level().as_str(),
                )
                .map_err(|error| refusal::breg(error, runtime))?,
                member: Member::Register(Box::new(inputs)),
            })
        }
        "casework" => {
            use registry_casework::{startup_report, RuntimeConfigError, RuntimeError};
            let refused = |error: RuntimeConfigError| {
                refusal::casework(&match startup_report(runtime, &error, posture) {
                    Some(report) => RuntimeError::ConfigurationRefused(report),
                    None => RuntimeError::Config(error),
                })
            };
            let config = registry_casework::RuntimeConfig::load(runtime, posture)
                .map_err(refused)?
                .config;
            let package = config.load_package().map_err(refused)?;
            let verified =
                registry_casework::verify_casework_package(&config.package, package.project())
                    .map_err(|error| error.to_string())?;
            // The native loader closes the file set over policy, display schemas
            // and context exports. REVISION belongs to packaging, not authoring.
            if package.digest() != verified.digest()
                || !verified
                    .files()
                    .filter(|path| !registry_platform_config::package::is_envelope_file(path))
                    .all(|path| {
                        let limit = registry_casework::package_limits().max_file_bytes;
                        read_asset(project, path, limit).is_some_and(|bytes| {
                            verified.file_digest(path) == Some(sha256_uri(&bytes))
                        })
                    })
            {
                return Err(differs());
            }
            Ok(Verified {
                package: package.digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path,
                stop_within: CASEWORK_STOP,
                log_level: registry_casework::operational_log_level(
                    log_variable("CASEWORK_LOG").as_deref(),
                )
                .map_err(|error| refusal::casework(&error))?,
                member: Member::FromPath(runtime.to_owned()),
            })
        }
        "messaging" => {
            use registry_messaging::{
                config::{startup_report, RuntimeConfig, RuntimeConfigError},
                runtime::{operational_log_level, RuntimeError},
            };
            let refused = |error: RuntimeConfigError| {
                refusal::messaging(match startup_report(runtime, &error, posture) {
                    Some(report) => RuntimeError::ConfigurationRefused(report),
                    None => RuntimeError::Config(error),
                })
            };
            let config = RuntimeConfig::load(runtime, posture).map_err(refused)?;
            let prepared = config.load_package().map_err(refused)?;
            if !messaging_matches(project, &prepared) {
                return Err(differs());
            }
            Ok(Verified {
                package: prepared.package.digest().to_owned(),
                listeners: std::iter::once(config.listener.bind.socket_addr())
                    .chain(
                        config
                            .metrics_listener
                            .map(|metrics| metrics.bind.socket_addr()),
                    )
                    .collect(),
                audit: config.audit.path,
                stop_within: MESSAGING_STOP,
                log_level: operational_log_level(log_variable("MESSAGING_LOG").as_deref())
                    .map_err(refusal::messaging)?,
                member: Member::FromPath(runtime.to_owned()),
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
                .map_err(|error| error.to_string())?;
            let bundle = inputs.bundle();
            evidence_matches(project, bundle).ok_or_else(differs)?;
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
                audit: config.audit.path.as_ref().map(PathBuf::from),
                // A target for Evidence, which lets an admitted evaluation
                // finish and be audited however long it takes.
                stop_within: Duration::from_millis(
                    config.listener.shutdown_grace_milliseconds.get(),
                ),
                log_level: match log_variable("EVIDENCE_LOG").as_deref() {
                    None | Some("info") => LevelFilter::INFO,
                    Some("warn") => LevelFilter::WARN,
                    Some("error") => LevelFilter::ERROR,
                    _ => return Err("EVIDENCE_LOG must be one of error, warn, info.".to_owned()),
                },
                member: Member::Evidence(Box::new(inputs)),
            })
        }
        _ => Err("unsupported product".to_owned()),
    }
}

fn messaging_matches(
    project: &Path,
    prepared: &registry_messaging::package::LoadedPackage,
) -> bool {
    registry_messaging::package::load_project(project)
        .is_ok_and(|source| source.files == prepared.files)
}

fn breg_matches(project: &Path, manifest: &registry_breg::package::PackageManifest) -> bool {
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
        let Some(bytes) = relative.and_then(|path| read_asset(project, path, file.size)) else {
            return false;
        };
        if sha256_uri(&bytes) != file.sha256 {
            return false;
        }
    }
    true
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
fn evidence_matches(root: &Path, bundle: &Bundle) -> Option<()> {
    use registry_evidence::config::EVIDENCE_BUNDLE_FORMAT;
    use registry_platform_yaml::{Expect, Reader};

    let bytes = read_asset(root, PROJECT_FILE, MAX_SOURCE_ARTIFACT_BYTES)?;
    let project = read_project(PROJECT_FILE, &bytes).ok()?.value;
    if !validate_project(&project).is_empty() {
        return None;
    }
    let scripts = evidence_assets(root, &project, bundle)?;
    let routes = evidence_routes(root, &project, bundle)?;
    let compiled = compile_with_pack_routes(&project, &scripts, &routes).ok()?;
    let actual = Reader::new(PROJECT_FILE)
        .read(
            bundle.artifact(PROJECT_FILE)?,
            &Expect::one(&EVIDENCE_BUNDLE_FORMAT),
        )
        .ok()?
        .to_json_value();
    let model = compiled.model.as_object()?;
    if model
        .iter()
        .any(|(key, value)| actual.get(key) != Some(value))
        || actual.get("maximumHolderBoundBatchSize") != model.get("maximumHolderBoundBatchSize")
        || compiled
            .artifacts
            .iter()
            .any(|(path, bytes)| bundle.artifact(path) != Some(bytes.as_slice()))
    {
        return None;
    }
    Some(())
}

fn evidence_assets(
    root: &Path,
    project: &EvidenceProject,
    bundle: &Bundle,
) -> Option<BTreeMap<String, String>> {
    let mut assets = BTreeMap::new();
    let mut add = |path: &str, limit: u64| {
        let bytes = read_asset(root, path, limit)?;
        assets.insert(path.to_owned(), String::from_utf8(bytes).ok()?);
        Some(())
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
            let bytes = read_asset(root, path, MAX_SOURCE_ARTIFACT_BYTES)?;
            if bundle.artifact(path)? != bytes {
                return None;
            }
        }
    }
    Some(assets)
}

fn evidence_routes(
    root: &Path,
    project: &EvidenceProject,
    bundle: &Bundle,
) -> Option<Vec<CheckedPackRoute>> {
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
        let pack = bundle.source_pack(id.as_str())?.pack();
        let contract = pack
            .source_routes
            .get(source.route.as_str())?
            .evidence
            .as_ref()?;
        let prefix = format!("adapter-packs/{}", source.pack.id);
        let read =
            |name: &str| read_asset(root, &format!("{prefix}/{name}"), MAX_SOURCE_ARTIFACT_BYTES);
        let pack_bytes = read("pack.yaml")?;
        let mut artifacts = BTreeMap::new();
        for reference in pack.pinned_files() {
            artifacts.insert(reference.path.clone(), read(&reference.path)?);
        }
        let schema = |path: &str| serde_json::from_slice(artifacts.get(path)?).ok();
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
    Some(routes)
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
        assert!(messaging_matches(&project, &prepared));
        let template = prepared
            .files
            .iter_mut()
            .find(|file| file.path.ends_with(".j2"))
            .unwrap();
        template.sha256 = format!("sha256:{}", "0".repeat(64));
        assert!(!messaging_matches(&project, &prepared));
    }

    #[test]
    fn unsupported_products_cannot_return_a_package_digest() {
        let posture = registry_platform_config::declared(Some("development")).unwrap();
        assert_eq!(
            verify("unknown", Path::new("."), Path::new("."), posture).err(),
            Some("unsupported product".to_owned())
        );
    }
}
