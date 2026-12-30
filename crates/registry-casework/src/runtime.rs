use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::{Arg, Command};
use futures::FutureExt;
use registry_casework_core::{ReviewContextPolicy, ReviewContextProvider};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{
    DeclaredPosture, LoadedRuntimeConfig, Posture, SecretError, SecretReference, SecretResolver,
    UrlHookDestinationConfig,
};
use registry_platform_crypto::delivery_signature::{self, DeliveryKey, DeliveryKeys};
#[cfg(feature = "postgres-test")]
use registry_platform_dispatch::postgres::DispatchOutcome;
use registry_platform_dispatch::postgres::{DispatchWorker, Disposition, WorkerConfig};
use registry_platform_httputil::destination::{
    EventDestinationPolicy, EventDestinationRequestTemplate, SignedEventHeaders,
};
#[cfg(any(test, feature = "postgres-test"))]
use registry_platform_httputil::destination::{
    MAX_DESTINATION_REQUEST_HEADER_BYTES, MAX_DESTINATION_TARGET_BYTES,
};
use registry_platform_httputil::PeerPolicy;
use registry_platform_yaml::escape_pointer_segment;
use thiserror::Error;
use tokio::sync::mpsc;
use tracing_subscriber::filter::LevelFilter;

mod completion;
pub use completion::CompletionBacklog;

use crate::{
    router, CaseworkAuthenticator, CaseworkService, HttpState, PostgresStore, RuntimeConfig,
};

/// How often due clocks and expired questions are handled.
const MAINTENANCE_PERIOD: Duration = Duration::from_secs(2);
/// Fixed delay between retry attempts for review completion deliveries.
const DEFAULT_COMPLETION_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Allow one full source-status deadline or completion lease to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

pub(crate) struct ReviewCompletionTarget {
    policy: EventDestinationPolicy,
    request_template: EventDestinationRequestTemplate,
    keys: DeliveryKeys,
    timeout: Duration,
    maximum_attempts: u32,
    retry: Duration,
}

impl ReviewCompletionTarget {
    #[cfg(any(test, feature = "postgres-test"))]
    pub(crate) fn for_test(
        url: &str,
        keys: DeliveryKeys,
        timeout: Duration,
        maximum_attempts: u32,
        retry: Duration,
        peer_policy: PeerPolicy,
    ) -> Self {
        let parsed = reqwest::Url::parse(url).expect("test completion URL");
        let selected = registry_platform_httputil::select::select_destination(&parsed, None, &[])
            .expect("test completion destination");
        let policy = EventDestinationPolicy::from_selected("test-completion", &selected)
            .expect("test completion policy")
            .with_peer_policy(peer_policy);
        let path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        let request_template = EventDestinationRequestTemplate::signed_recipient_event_delivery(
            path,
            crate::config::MAX_COMPLETION_BODY_BYTES,
            MAX_DESTINATION_TARGET_BYTES
                + MAX_DESTINATION_REQUEST_HEADER_BYTES
                + crate::config::MAX_COMPLETION_BODY_BYTES,
        )
        .expect("test completion template");
        Self {
            policy,
            request_template,
            keys,
            timeout,
            maximum_attempts,
            retry,
        }
    }
}

fn completion_key_path(id: &str, member: &str) -> String {
    format!("destinations.hooks.{id}.{member}")
}

fn resolve_completion_key(
    secrets: &SecretResolver,
    path: &str,
    reference: &SecretReference,
) -> Result<DeliveryKey, CompletionKeyError> {
    let secret = secrets
        .resolve_binary_reference(reference)
        .map_err(|reason| CompletionKeyError::Unavailable {
            path: path.to_owned(),
            reason,
        })?;
    let bytes = secret.expose_secret();
    DeliveryKey::new(bytes).map_err(|source| CompletionKeyError::Invalid {
        path: path.to_owned(),
        length: bytes.len(),
        trailing_newline: bytes.ends_with(b"\n"),
        source,
    })
}

/// Resolve every configured completion destination and its signing keys.
pub(crate) fn review_completion_targets(
    configured: &BTreeMap<String, UrlHookDestinationConfig>,
    secrets: &SecretResolver,
    peer_policy: PeerPolicy,
) -> Result<BTreeMap<String, Arc<ReviewCompletionTarget>>, Vec<CompletionKeyError>> {
    use crate::config::{build_hook_destination, CURRENT_COMPLETION_KEY, PREVIOUS_COMPLETION_KEY};

    let mut targets = BTreeMap::new();
    let mut errors = Vec::new();
    for (id, target) in configured {
        let pointer = format!("/destinations/hooks/{}", escape_pointer_segment(id));
        let (policy, request_template) = match build_hook_destination(id, target, &pointer) {
            Ok((policy, template)) => (policy.with_peer_policy(peer_policy), template),
            Err(refusal) => {
                errors.push(CompletionKeyError::Destination {
                    path: refusal.dotted_path,
                    pointer: refusal.member,
                    reason: refusal.message,
                    suggested_action: refusal.suggested_action,
                });
                continue;
            }
        };
        let current_path = completion_key_path(id, CURRENT_COMPLETION_KEY);
        let previous_path = completion_key_path(id, PREVIOUS_COMPLETION_KEY);
        let current = resolve_completion_key(secrets, &current_path, &target.hmac_sha256_key_ref);
        let previous = target
            .previous_hmac_sha256_key_ref
            .as_ref()
            .map(|reference| resolve_completion_key(secrets, &previous_path, reference))
            .transpose();
        let current = current.map_err(|error| errors.push(error));
        let previous = previous.map_err(|error| errors.push(error));
        let (Ok(current), Ok(previous)) = (current, previous) else {
            continue;
        };
        let Ok(keys) = DeliveryKeys::new(current, previous) else {
            errors.push(CompletionKeyError::PreviousEqualsCurrent {
                current: current_path,
                previous: previous_path,
            });
            continue;
        };
        targets.insert(
            id.clone(),
            Arc::new(ReviewCompletionTarget {
                policy,
                request_template,
                keys,
                timeout: Duration::from_millis(u64::from(target.attempt_timeout_milliseconds)),
                maximum_attempts: u32::from(target.maximum_attempts),
                retry: DEFAULT_COMPLETION_RETRY_DELAY,
            }),
        );
    }
    let labeled_keys = targets
        .iter()
        .flat_map(|(id, target)| {
            std::iter::once((
                completion_key_path(id, CURRENT_COMPLETION_KEY),
                target.keys.current(),
            ))
            .chain(
                target
                    .keys
                    .previous()
                    .map(|key| (completion_key_path(id, PREVIOUS_COMPLETION_KEY), key)),
            )
        })
        .collect::<Vec<_>>();
    if let Err(error) = delivery_signature::distinct_delivery_keys(
        labeled_keys.iter().map(|(path, key)| (path.as_str(), *key)),
    ) {
        errors.push(CompletionKeyError::Repeated {
            first: error.first().to_owned(),
            second: error.second().to_owned(),
        });
    }
    if errors.is_empty() {
        Ok(targets)
    } else {
        Err(errors)
    }
}

/// The completion delivery worker: one lane, so each delivery is leased
/// immediately before its remote call and a slow receiver never holds a
/// lease on the rows behind it.
async fn review_completion_worker(
    store: PostgresStore,
    targets: BTreeMap<String, Arc<ReviewCompletionTarget>>,
) -> Result<
    DispatchWorker<completion::CompletionStore, completion::CompletionTransport>,
    RuntimeError,
> {
    let targets = Arc::new(targets);
    let dispatcher = completion::completion_dispatcher(store, Arc::clone(&targets)).await?;
    let transport = completion::CompletionTransport::new(targets);
    Ok(DispatchWorker::new(
        dispatcher,
        Arc::new(transport),
        WorkerConfig {
            concurrency: NonZeroUsize::MIN,
            idle_poll: Duration::from_secs(1),
        },
    ))
}

fn completion_failure_diagnostic(destination: &str, attempt: i32, disposition: Disposition) {
    tracing::warn!(
        destination,
        attempt,
        failure_class = "delivery_failed",
        "Casework completion attempt failed"
    );
    if matches!(
        disposition,
        Disposition::DeadLettered | Disposition::Expired
    ) {
        tracing::warn!(
            destination,
            attempt,
            terminal_state = disposition.as_str(),
            "Casework completion delivery exhausted"
        );
    }
}

#[cfg(feature = "postgres-test")]
fn test_completion_targets(
    destination_id: &str,
    url: String,
    signing_key: &str,
    maximum_attempts: u32,
    peer_policy: PeerPolicy,
) -> Result<completion::CompletionTargets, crate::ReviewRuntimeError> {
    Ok(Arc::new(BTreeMap::from([(
        destination_id.to_owned(),
        Arc::new(ReviewCompletionTarget::for_test(
            &url,
            DeliveryKeys::new(
                DeliveryKey::new(signing_key.as_bytes())
                    .map_err(|_| crate::ReviewRuntimeError::Invalid)?,
                None,
            )
            .expect("one validated key"),
            Duration::from_secs(10),
            maximum_attempts,
            Duration::from_secs(1),
            peer_policy,
        )),
    )])))
}

/// Deliver due completions to one destination until none is due, one at a
/// time, as the worker's single lane does.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn dispatch_review_completions_once_for_test(
    store: PostgresStore,
    destination_id: &str,
    url: String,
    signing_key: &str,
    peer_policy: PeerPolicy,
) -> Result<(), crate::ReviewRuntimeError> {
    let targets = test_completion_targets(destination_id, url, signing_key, 3, peer_policy)?;
    let dispatcher = completion::completion_dispatcher(store, Arc::clone(&targets)).await?;
    let transport = completion::CompletionTransport::new(targets);
    for _ in 0..50 {
        match dispatcher.dispatch_once(&transport).await {
            Ok(DispatchOutcome::Idle) => break,
            Ok(_) => {}
            Err(_) => return Err(crate::StoreError::Unavailable.into()),
        }
    }
    Ok(())
}

/// One leased completion delivery, held by a test between its claim and
/// its finish.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub struct ReviewCompletionLeaseForTest(
    registry_platform_dispatch::postgres::LeasedJob<crate::LeasedReviewCompletion>,
);

#[cfg(feature = "postgres-test")]
impl ReviewCompletionLeaseForTest {
    #[must_use]
    pub fn attempt(&self) -> i16 {
        self.0.attempt
    }

    #[must_use]
    pub fn event(&self) -> &registry_casework_core::ReviewCompletion {
        &self.0.job.event
    }

    #[must_use]
    pub fn destination_id(&self) -> &str {
        &self.0.job.destination_id
    }

    #[must_use]
    pub fn recipient_binding(&self) -> &str {
        &self.0.job.recipient_binding
    }
}

/// Lease the next due completion delivery as a worker configured with only
/// `destination_id`, allowing `maximum_attempts`, would, without sending it.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn claim_review_completion_for_test(
    store: PostgresStore,
    destination_id: &str,
    maximum_attempts: u32,
) -> Result<Option<ReviewCompletionLeaseForTest>, crate::ReviewRuntimeError> {
    let targets = test_completion_targets(
        destination_id,
        "http://127.0.0.1/completion".to_owned(),
        "synthetic-test-key-not-for-use!!",
        maximum_attempts,
        PeerPolicy::RefuseDevelopmentPeer,
    )?;
    let dispatcher = completion::completion_dispatcher(store, targets).await?;
    let claim = dispatcher
        .claim()
        .await
        .map_err(|_| crate::StoreError::Unavailable)?;
    Ok(claim.leased().map(ReviewCompletionLeaseForTest))
}

/// Record the outcome of a leased completion delivery under its lease.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn finish_review_completion_for_test(
    store: PostgresStore,
    destination_id: &str,
    maximum_attempts: u32,
    lease: &ReviewCompletionLeaseForTest,
    delivered: bool,
) -> Result<(), crate::ReviewRuntimeError> {
    let targets = test_completion_targets(
        destination_id,
        "http://127.0.0.1/completion".to_owned(),
        "synthetic-test-key-not-for-use!!",
        maximum_attempts,
        PeerPolicy::RefuseDevelopmentPeer,
    )?;
    let dispatcher = completion::completion_dispatcher(store, targets).await?;
    let outcome = if delivered {
        registry_platform_dispatch::SendOutcome::Accepted {
            receiver_reference: None,
        }
    } else {
        registry_platform_dispatch::SendOutcome::Transient { retry_after: None }
    };
    dispatcher
        .finish(
            &lease.0,
            registry_platform_dispatch::Sent {
                outcome,
                detail: (),
            },
        )
        .await
        .map_err(|_| crate::StoreError::Unavailable)?;
    Ok(())
}

async fn deliver_review_completion(
    target: &ReviewCompletionTarget,
    delivery: &crate::LeasedReviewCompletion,
) -> bool {
    let Ok(event_value) = serde_json::to_value(&delivery.event) else {
        return false;
    };
    let Ok(body) = registry_platform_canonical_json::canonicalize_json(&event_value) else {
        return false;
    };
    let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
        return false;
    };
    let timestamp = now.as_secs();
    let timestamp_str = timestamp.to_string();
    let id = delivery.event.event_id.to_string();
    let Ok(signature) = delivery_signature::sign(&target.keys, &id, timestamp, &body) else {
        return false;
    };
    let Ok(request) = target.request_template.render_signed_recipient_event(
        SignedEventHeaders {
            id: id.as_bytes(),
            timestamp: timestamp_str.as_bytes(),
            signature: signature.as_bytes(),
        },
        delivery.recipient_binding.as_bytes(),
        body,
    ) else {
        return false;
    };
    let Ok(response) = target.policy.send(request, target.timeout).await else {
        return false;
    };
    // Acknowledgement is decided from the status line. Dropping the response
    // avoids buffering a receiver body or waiting for it to finish streaming.
    completion_acknowledged(response.status())
}

fn completion_acknowledged(status: reqwest::StatusCode) -> bool {
    status.is_success()
}

#[must_use]
pub fn command() -> Command {
    Command::new("casework")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Run and maintain Registry Casework")
        .arg(
            Arg::new("runtime-config")
                .long("runtime-config")
                .value_name("ABSOLUTE_FILE")
                .help("Runtime configuration file")
                .required(true),
        )
        .arg(
            Arg::new("posture")
                .long("posture")
                .global(true)
                .value_name("POSTURE")
                .help("Declared posture: development or production. Unset means production."),
        )
        .subcommand_required(true)
        .subcommand(Command::new("serve").about("Run the Casework HTTP service"))
}

/// `CASEWORK_LOG` is a closed vocabulary, not a tracing filter directive: it
/// accepts exactly `error`, `warn`, or `info`, and the level applies to the
/// Casework crates only. Any other value, including a tracing directive that
/// would otherwise enable a dependency's own debug or trace logging, is
/// refused rather than silently accepted.
pub fn operational_log_level(value: Option<&str>) -> Result<LevelFilter, RuntimeError> {
    registry_platform_config::logging::operational_log_level(value.unwrap_or("info"))
        .ok_or(RuntimeError::Logging)
}

pub async fn run(
    matches: &clap::ArgMatches,
    declared: DeclaredPosture,
) -> Result<(), RuntimeError> {
    let path = matches
        .get_one::<String>("runtime-config")
        .ok_or(RuntimeError::Arguments)?;
    match matches.subcommand_name() {
        Some("serve") => {
            let shutdown =
                registry_platform_httpsec::shutdown_signal().map_err(RuntimeError::Signal)?;
            serve_from_path_until(path, declared, shutdown).await
        }
        _ => Err(RuntimeError::Arguments),
    }
}

/// Build the read-only providers the package declares from exact captured exports.
pub fn build_context_providers(
    config: &RuntimeConfig,
    package: &crate::LoadedCaseworkPackage,
    secrets: &SecretResolver,
    posture: Posture,
) -> Result<Vec<Arc<dyn ReviewContextProvider>>, RuntimeError> {
    let project = package.project();
    let mut providers: Vec<Arc<dyn ReviewContextProvider>> = Vec::new();
    for provider in &project.context_providers {
        let Some(binding) = config.context_providers.get(&provider.deployment_ref) else {
            continue;
        };
        let unserved = registry_casework_breg::unserved_capabilities(project, provider);
        if !unserved.is_empty() {
            return Err(RuntimeError::UnservedContextCapability(
                unserved
                    .iter()
                    .map(|finding| {
                        format!(
                            "\n  {}\n  next: {}",
                            finding.message, finding.suggested_action
                        )
                    })
                    .collect(),
            ));
        }
        let description = provider
            .description
            .as_deref()
            .and_then(|path| package.context_export(path))
            .ok_or_else(|| RuntimeError::ContextProviderConfiguration(provider.id.clone()))?;
        let review_policy_ids = project
            .review_policies
            .iter()
            .filter_map(|review_policy| match &review_policy.context {
                ReviewContextPolicy::CurrentSource {
                    provider: selected, ..
                } if selected == &provider.id => Some(review_policy.id.clone()),
                ReviewContextPolicy::Submitted | ReviewContextPolicy::CurrentSource { .. } => None,
            })
            .collect();
        let built = registry_casework_breg::build_provider(
            binding,
            provider,
            description,
            secrets,
            posture,
        )
        .map(|built| built.with_review_policy_ids(review_policy_ids))
        .map_err(|_| RuntimeError::ContextProviderConfiguration(provider.id.clone()))?;
        providers.push(Arc::new(built));
    }
    if config.context_providers.keys().any(|deployment| {
        !project
            .context_providers
            .iter()
            .any(|provider| &provider.deployment_ref == deployment)
    }) {
        return Err(RuntimeError::ContextProviderConfiguration(String::new()));
    }
    Ok(providers)
}

/// Refuse to serve a database whose activation ledger does not name this
/// configuration: no package applied, another database's identity, another
/// package, or a split-role activation whose runtime credential can now write the ledger,
/// or a runtime credential that cannot write the ledger and does not hold
/// the grants a split-role apply issues it.
/// It only reads, and returns the role mode the runtime credential has.
pub async fn check_activation(
    store: &PostgresStore,
    database_id: &str,
    package_digest: &str,
    posture: Posture,
) -> Result<crate::RoleMode, RuntimeError> {
    let active = store
        .active_activation()
        .await?
        .ok_or(RuntimeError::NotActivated)?;
    if active.database_id != database_id {
        return Err(RuntimeError::DatabaseIdMismatch);
    }
    if active.package_digest != package_digest {
        return Err(RuntimeError::PackageNotActive {
            active: active.package_digest,
            configured: package_digest.to_owned(),
        });
    }
    if active.posture != posture {
        return Err(RuntimeError::ActivationPostureMismatch(active.posture));
    }
    let (role_mode, grants_current) = store
        .effective_role()
        .await?
        .ok_or(RuntimeError::NotActivated)?;
    if active.role_mode == crate::RoleMode::Split && role_mode == crate::RoleMode::Single {
        return Err(RuntimeError::RoleModeWeakened {
            fix: store.role_mode_weakened_fix().await?,
        });
    }
    // The credential decides the mode, not the ledger row: a single-role
    // activation whose runtime credential was rotated to a separate role is
    // split, and serves only once apply has issued that role its grants.
    if role_mode == crate::RoleMode::Split && !grants_current {
        return Err(RuntimeError::RuntimeGrantsMissing);
    }
    Ok(role_mode)
}

/// Say in the log which open work the configured package blocks. The other
/// work continues, so this never refuses to serve. A process still serving
/// the earlier package may have accepted work after `apply` counted it.
pub async fn report_open_work(
    store: &PostgresStore,
    project: &registry_casework_core::CaseworkProject,
    providers: &[&dyn ReviewContextProvider],
    completion_destinations: &[String],
) -> Result<crate::OpenWork, RuntimeError> {
    let open_work = store
        .open_work(project, providers, completion_destinations)
        .await?;
    for group in open_work.blocked_groups() {
        tracing::warn!("{}. To resolve: {}", group.blocked, group.exit);
    }
    Ok(open_work)
}

pub async fn serve_from_path(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
) -> Result<(), RuntimeError> {
    serve_from_path_until(path, declared, std::future::pending()).await
}

/// Drain the listeners and join the background workers on a host stop.
pub async fn serve_from_path_until(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    StartupInputs::load(path, declared)?
        .serve_until(shutdown)
        .await
}

/// The runtime configuration and package one start serves. Neither is read again
/// after [`Self::load`], so what a caller inspected here is what
/// [`Self::serve_until`] runs.
pub struct StartupInputs {
    path: PathBuf,
    declared: DeclaredPosture,
    loaded: LoadedRuntimeConfig<RuntimeConfig>,
    package: crate::LoadedCaseworkPackage,
    held: bool,
}

impl StartupInputs {
    pub fn load(path: impl AsRef<Path>, declared: DeclaredPosture) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        let loaded = RuntimeConfig::load(path, declared)
            .map_err(|error| configuration_refusal(path, declared, error))?;
        // The posture is reported once, also when the package is then refused.
        let package = loaded
            .config
            .load_package()
            .inspect_err(|_| loaded.posture.log_startup())?;
        Ok(Self {
            path: path.to_owned(),
            declared,
            loaded,
            package,
            held: false,
        })
    }

    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.loaded.config
    }

    #[must_use]
    pub fn package(&self) -> &crate::LoadedCaseworkPackage {
        &self.package
    }

    /// Serve without the work that acts on its own, for a start after a
    /// restore: until a start without this, no clock fires, no retention or
    /// absence-cover pass runs, no file is removed from the document store and
    /// no review result or task event is delivered. The API runs, and so does the wait for
    /// the file reservations its requests started. Deadlines keep running: the
    /// next ordinary start applies every clock and expiry that passed
    /// meanwhile, and a result past its retention is never delivered.
    #[must_use]
    pub fn without_sending(mut self) -> Self {
        self.held = true;
        self
    }

    /// Whether [`Self::without_sending`] applies to this start.
    #[must_use]
    pub fn sending_held(&self) -> bool {
        self.held
    }

    /// Serve until `shutdown` resolves, then drain as
    /// [`serve_from_path_until`] does.
    pub async fn serve_until(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), RuntimeError> {
        serve_inputs(self, shutdown).await
    }
}

fn configuration_refusal(
    path: &Path,
    declared: DeclaredPosture,
    error: crate::RuntimeConfigError,
) -> RuntimeError {
    match crate::config::startup_report(path, &error, declared) {
        Some(report) => RuntimeError::ConfigurationRefused(report),
        None => RuntimeError::Config(error),
    }
}

async fn serve_inputs(
    inputs: StartupInputs,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    let StartupInputs {
        path,
        declared,
        loaded,
        package,
        held,
    } = inputs;
    loaded.posture.log_startup();
    let config = loaded.config;
    for (deployment, binding) in &config.context_providers {
        let field = format!("contextProviders.{deployment}.humanSourceReads.readUrl");
        binding
            .check_read_url_at_startup(&field)
            .await
            .map_err(
                |refusal| crate::RuntimeConfigError::InvalidContextProvider {
                    path: field,
                    pointer: format!(
                        "/contextProviders/{}{}",
                        escape_pointer_segment(deployment),
                        refusal.member
                    ),
                    reason: refusal.reason,
                },
            )
            .map_err(|error| configuration_refusal(&path, declared, error))?;
    }
    let package_digest = package.digest().to_owned();
    tracing::info!(package_digest = %package_digest, "verified Casework package");
    let project = package.project();
    let secrets = Arc::new(secret_resolver(&config, loaded.development.as_ref())?);
    let call_context = config
        .call_context_verifier(&secrets)
        .map_err(RuntimeError::ConfigurationRefused)?;
    let audit = open_audit(&config, &secrets, None, declared.posture).await?;
    let store = PostgresStore::connect_runtime_pooled(
        &config.database.as_database_config(),
        config.database.pool.as_ref(),
        &secrets,
        loaded.development.as_ref(),
    )?
    .with_audit(audit.clone());
    store.ready().await?;

    let providers = build_context_providers(&config, &package, &secrets, declared.posture)?;
    let provider_refs = providers
        .iter()
        .map(|provider| provider.as_ref())
        .collect::<Vec<_>>();
    let role_mode = check_activation(
        &store,
        config.database_id(),
        &package_digest,
        declared.posture,
    )
    .await?;
    report_open_work(
        &store,
        project,
        &provider_refs,
        &config.completion_destination_ids(),
    )
    .await?;
    if role_mode == crate::RoleMode::Single {
        tracing::warn!(
            role_mode = role_mode.as_str(),
            "{}",
            crate::SINGLE_ROLE_STATEMENT
        );
    } else {
        tracing::info!(role_mode = role_mode.as_str(), "Casework runtime role mode");
    }

    let verifiers = config
        .issuer_verifiers(&secrets, loaded.development.as_ref())
        .await?;
    let peer_policy = PeerPolicy::from_posture(declared.posture);
    let authenticator = Arc::new(
        CaseworkAuthenticator::new(project, verifiers)
            .map_err(RuntimeError::IssuerSet)?
            .with_call_context_verifier(call_context)
            .with_peer_policy(peer_policy)
            .with_human_source_audiences(config.human_source_audiences(project))
            .with_delegated_staff_readers(
                config
                    .authentication
                    .oidc
                    .delegated_staff_readers
                    .clone()
                    .unwrap_or_default(),
            ),
    );
    let task_authority = config
        .task_authority
        .as_ref()
        .map(|authority| {
            crate::task_grants::TaskAuthority::load(
                authority,
                &secrets,
                audit.identifiers(),
                declared.posture,
            )
        })
        .transpose()?;
    let targets = review_completion_targets(&config.destinations.hooks, &secrets, peer_policy)
        .map_err(|errors| {
            errors
                .into_iter()
                .next()
                .expect("completion target refusal")
        })?;
    let task_hooks = crate::TaskHooks::activate(
        &project.hook_declarations(),
        &config.destinations.hooks,
        &secrets,
        crate::TaskHookIdentity {
            posture: declared.posture,
            database_id: config.database_id().to_owned(),
            package_digest: package_digest.clone(),
            project_id: project.project.id.to_string(),
        },
        store.task_hook_schema().await?,
        config.retention.hook_payload_retention(),
    )?;
    let store = store.with_task_hooks(task_hooks.clone());
    let hook_delivery = task_hooks.delivery(store.clone(), audit.clone());
    // The worker holds an event back when this deployment no longer has the
    // receiver it was captured for, so each is named and refuses nothing.
    for blocked in task_hooks.blocked_deliveries(store.clone()).await? {
        blocked.warn();
    }
    let document_store = config
        .document_store
        .as_ref()
        .map(|binding| crate::DocumentStore::from_config(binding, &secrets, declared.posture))
        .transpose()
        .map_err(|member| crate::RuntimeConfigError::InvalidDocumentStore {
            member,
            reason: "the value it names could not be read or used".to_owned(),
        })
        .map_err(|error| configuration_refusal(&path, declared, error))?;
    if let Some(missing) = config.missing_document_store(project) {
        tracing::error!(
            reason = %missing,
            "cases that need a file cannot be settled with one, and files cannot be opened, until \
             documentStore is configured; every other case is served"
        );
    }
    for warning in config.initiator_issuer_warnings(project) {
        tracing::warn!(
            code = %warning.code,
            path = %warning.path,
            action = %warning.suggested_action,
            "{}",
            warning.message
        );
    }
    let mut service = CaseworkService::new(store.clone(), project.clone(), providers)?
        .with_task_authority(task_authority)
        .with_document_store(document_store)
        .with_completion_destinations(targets.keys().cloned());
    service.group_sources = Arc::new(
        config
            .group_sources
            .iter()
            .map(|(policy, binding)| {
                let reader = binding
                    .reader(Arc::clone(&secrets), declared.posture)
                    .map_err(|_invalid_group_source_binding| {
                        RuntimeError::ContextProviderConfiguration(policy.clone())
                    })?;
                Ok((policy.clone(), reader))
            })
            .collect::<Result<_, RuntimeError>>()?,
    );
    let completion_worker = review_completion_worker(store.clone(), targets).await?;

    // Acquire both sockets before the first maintenance or delivery side effect.
    let listener = tokio::net::TcpListener::bind(config.listener.bind.socket_addr())
        .await
        .map_err(RuntimeError::Listen)?;
    let metrics_listener = match &config.metrics_listener {
        Some(metrics) => Some(
            tokio::net::TcpListener::bind(metrics.bind.socket_addr())
                .await
                .map_err(RuntimeError::MetricsListen)?,
        ),
        None => None,
    };
    let (finish, maintenance_stop) = tokio::sync::watch::channel(false);
    let completion_stop = finish.subscribe();
    let mut workers: Vec<Worker> = vec![
        (
            "maintenance",
            Box::pin(case_maintenance(
                service.clone(),
                maintenance_stop,
                MAINTENANCE_PERIOD,
            )),
        ),
        (
            "file deletion",
            Box::pin(file_deletion(
                service.clone(),
                finish.subscribe(),
                MAINTENANCE_PERIOD,
            )),
        ),
        (
            "file reservations",
            Box::pin(file_reservations(service.clone(), finish.subscribe())),
        ),
        (
            "review completion delivery",
            Box::pin(completion_worker.run(completion_stop)),
        ),
        (
            "task hook delivery",
            Box::pin(hook_delivery.run(finish.subscribe())),
        ),
    ];
    // A list of what a held start runs, so other work waits by default.
    if held {
        let (running, waiting): (Vec<_>, Vec<_>) = workers
            .into_iter()
            .partition(|(name, _)| *name == "file reservations");
        workers = running;
        let waiting: Vec<_> = waiting.iter().map(|(name, _)| *name).collect();
        tracing::warn!(
            waiting = %waiting.join(", "),
            "Casework started without sending after a restore; this work does not run until an ordinary start"
        );
    }
    let names: Vec<_> = workers.iter().map(|(name, _)| *name).collect();
    tracing::info!(workers = %names.join(", "), "Casework background work");
    let metrics_state = crate::metrics::MetricsState::new(
        store,
        project
            .context_providers
            .iter()
            .map(|provider| provider.id.clone())
            .collect(),
        package_digest.clone(),
        held,
    );
    let app = router(HttpState {
        posture: loaded.posture,
        service,
        authenticator,
        project: Arc::new(project.clone()),
    });
    let metrics = metrics_listener.map(|socket| {
        (
            socket,
            crate::metrics::metrics_router(metrics_state, declared.posture),
        )
    });
    serve_with_workers(
        (listener, app),
        metrics,
        finish,
        shutdown,
        workers,
        SHUTDOWN_GRACE,
    )
    .await
}

/// The recurring work on cases: due clocks and expired questions on every
/// `period`, retention and absence cover on every thirtieth.
async fn case_maintenance(
    service: CaseworkService,
    mut stop_signal: tokio::sync::watch::Receiver<bool>,
    period: Duration,
) {
    let mut interval = tokio::time::interval(period);
    let mut retention_ticks = 0_u8;
    loop {
        tokio::select! {
            biased;
            _ = stop_signal.changed() => return,
            _ = interval.tick() => {}
        }
        let stop = crate::review::MaintenanceStop(Some(&stop_signal));
        if let Err(error) = service.process_due_review_clocks_until(100, stop).await {
            tracing::warn!(error = %error, "Casework review clock pass did not complete");
        }
        retention_ticks = (retention_ticks + 1) % 30;
        if retention_ticks == 0 {
            if stop.requested() {
                return;
            }
            if let Err(error) = service.erase_expired_reviews().await {
                tracing::warn!(error = %error, "Casework review retention pass did not complete");
            }
            if stop.requested() {
                return;
            }
            if let Err(error) = service.store.prune_task_hook_deliveries().await {
                tracing::warn!(error = %error, "Casework task hook retention pass did not complete");
            }
            if stop.requested() {
                return;
            }
            if let Err(error) = service.erase_expired_review_staffing().await {
                tracing::warn!(error = %error, "Casework review staffing retention pass did not complete");
            }
            if stop.requested() {
                return;
            }
            if let Err(error) = service.erase_expired_directory_target_cursors().await {
                tracing::warn!(error = %error, "Casework directory target cursor retention pass did not complete");
            }
            if stop.requested() {
                return;
            }
            if let Err(error) = service.erase_expired_absence_cursors().await {
                tracing::warn!(error = %error, "Casework absence cursor retention pass did not complete");
            }
            if stop.requested() {
                return;
            }
            if let Err(error) = service.reconcile_review_absences_until(100, stop).await {
                tracing::warn!(error = %error, "Casework review absence-cover pass did not complete");
            }
        }
    }
}

/// The removal of files no case needs, asked of the document store every
/// `period`. It runs apart from the work on cases, because it waits for
/// another service.
async fn file_deletion(
    service: CaseworkService,
    mut stop_signal: tokio::sync::watch::Receiver<bool>,
    period: Duration,
) {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = stop_signal.changed() => return,
            _ = interval.tick() => {}
        }
        let stop = crate::review::MaintenanceStop(Some(&stop_signal));
        if let Err(error) = service.erase_released_review_files_until(stop).await {
            tracing::warn!(error = %error, "Casework file deletion pass did not complete");
        }
        // Return at once when the pass ended because of the stop.
        if stop.requested() {
            return;
        }
    }
}

/// Let the reservations of files end before the process does. They run apart
/// from their requests, so the draining listener does not wait for them.
async fn file_reservations(
    service: CaseworkService,
    mut stop_signal: tokio::sync::watch::Receiver<bool>,
) {
    // A closed channel is a stop as well.
    let _ = stop_signal.changed().await;
    service.file_reservations_ended().await;
}

/// Run the background work of `casework serve` that needs no listener.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn background_work_for_test(
    service: CaseworkService,
    stop: tokio::sync::watch::Receiver<bool>,
    period: Duration,
) {
    tokio::join!(
        case_maintenance(service.clone(), stop.clone(), period),
        file_deletion(service.clone(), stop.clone(), period),
        file_reservations(service, stop),
    );
}

type Listener = (tokio::net::TcpListener, axum::Router);
type Worker = (&'static str, futures::future::BoxFuture<'static, ()>);

async fn serve_with_workers(
    (listener, app): Listener,
    metrics: Option<Listener>,
    finish: tokio::sync::watch::Sender<bool>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    workers: Vec<Worker>,
    grace: Duration,
) -> Result<(), RuntimeError> {
    // A stop may have arrived during startup. Poll it before the first clock
    // tick or delivery claim, keeping the same future for the live listener.
    let mut shutdown = Box::pin(shutdown);
    if futures::poll!(&mut shutdown).is_ready() {
        return Ok(());
    }
    let mut stopping = finish.subscribe();
    let (worker_stopped, worker_stops) = mpsc::channel(WORKER_STOP_CAPACITY);
    // Keep the workers owned by this future. Wait for all, including a
    // pending audit settlement, even if a peer fails while draining.
    let run = async {
        let supervised = futures::future::join_all(
            workers
                .into_iter()
                .map(|(name, worker)| supervise(name, worker_stopped.clone(), worker)),
        );
        let (served, worked) = tokio::join!(
            serve_until_worker_stops(listener, app, metrics, worker_stops, finish, shutdown),
            supervised,
        );
        worked.into_iter().collect::<Result<(), _>>()?;
        served
    };
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => return result,
        _ = stopping.changed() => {}
    }
    tokio::time::timeout(grace, run)
        .await
        .map_err(|_| RuntimeError::ShutdownTimeout)?
}

/// Serve until a requested stop or a worker failure. The operator-private
/// metrics listener serves beside the API and stops with it.
async fn serve_until_worker_stops(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    metrics: Option<Listener>,
    stops: mpsc::Receiver<&'static str>,
    finish: tokio::sync::watch::Sender<bool>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    let mut metrics_stop = finish.subscribe();
    let metrics = async move {
        if let Some((metrics_listener, metrics_app)) = metrics {
            axum::serve(metrics_listener, metrics_app)
                .with_graceful_shutdown(async move {
                    let _ = metrics_stop.changed().await;
                })
                .await
                .map_err(RuntimeError::MetricsListen)?;
        }
        Ok::<_, RuntimeError>(())
    };
    let (requested, mut was_requested) = tokio::sync::oneshot::channel();
    let api = axum::serve(listener, app).with_graceful_shutdown(async move {
        tokio::select! {
            biased;
            _ = worker_stop(stops) => {}
            _ = shutdown => { let _ = requested.send(()); }
        }
        // The stop receiver has dropped, so supervised workers may return
        // normally. Stop new claims and metrics while admitted API calls drain.
        finish.send_replace(true);
    });
    let (served, measured) = tokio::join!(api, metrics);
    served.map_err(RuntimeError::Listen)?;
    measured?;
    was_requested
        .try_recv()
        .map_err(|_| RuntimeError::WorkerStopped)
}

/// One slot per supervised loop, so a stopping worker never blocks on the
/// listener reading its report.
const WORKER_STOP_CAPACITY: usize = 16;

/// Notify a live listener if a worker stops. Keep the failure in the join
/// result too, since a panic can occur after the listener starts draining.
async fn supervise(
    name: &'static str,
    stopped: mpsc::Sender<&'static str>,
    worker: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    // A panicked worker is discarded, never resumed.
    match std::panic::AssertUnwindSafe(worker).catch_unwind().await {
        Ok(()) if stopped.is_closed() => return Ok(()),
        Ok(()) => tracing::error!(worker = name, "a Casework background worker returned"),
        Err(_) => tracing::error!(worker = name, "a Casework background worker panicked"),
    }
    if stopped.send(name).await.is_err() {
        tracing::debug!(worker = name, "the Casework listener had already stopped");
    }
    Err(RuntimeError::WorkerStopped)
}

/// Resolve once a supervised background loop has stopped. A process whose
/// clocks no longer fire keeps neither its listener nor its readiness.
async fn worker_stop(mut stopped: mpsc::Receiver<&'static str>) {
    match stopped.recv().await {
        Some(worker) => tracing::error!(
            worker,
            "stopping the Casework listener after a background worker stopped"
        ),
        None => {
            tracing::error!("stopping the Casework listener after every background worker stopped")
        }
    }
}

/// Open the Casework audit destination the runtime configuration names.
///
/// The service passes no `process`. A companion process (operator tooling or
/// a one-shot subcommand) that writes audit while the service may hold the
/// destination passes its role, and writes to the sibling file
/// [`registry_platform_audit::AuditDestination::for_process`] names under its
/// own single-writer lock, or to stderr when the destination is `stdout`.
pub async fn open_audit(
    config: &RuntimeConfig,
    secrets: &SecretResolver,
    process: Option<&str>,
    posture: Posture,
) -> Result<crate::CaseworkAudit, RuntimeError> {
    let audit_secret = resolve_audit_secret(secrets, config.audit.key.hash_key_ref.as_str())?;
    let audit_profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        audit_secret.expose_secret().to_vec(),
    ))
    .map_err(|_| RuntimeError::Audit)?;
    let mut destination = config
        .audit
        .destination()
        .map_err(|error| RuntimeError::AuditDestination(error.to_string()))?;
    if let Some(process) = process {
        destination = destination
            .for_process(process)
            .map_err(|error| RuntimeError::AuditDestination(error.to_string()))?;
    }
    let writer = AuditWriter::open(destination, posture)
        .await
        .map_err(|error| RuntimeError::AuditDestination(error.operator_description()))?;
    Ok(crate::CaseworkAudit::new(
        writer,
        audit_profile.key_hasher(),
    ))
}

/// Resolve the audit key, naming the reference on refusal.
///
/// The audit destination is keyed before the listener binds, so this refusal is the
/// first line an operator sees on a mis-provisioned deployment. It carries a
/// valid configured reference and the rule that broke, never the key bytes.
fn resolve_audit_secret(
    secrets: &SecretResolver,
    reference: &str,
) -> Result<registry_platform_config::ProtectedSecret, RuntimeError> {
    secrets.resolve(reference).map_err(|error| {
        RuntimeError::AuditSecret(crate::describe_secret_failure(
            "audit.hashKeyRef",
            reference,
            &error,
        ))
    })
}

pub fn secret_resolver(
    config: &RuntimeConfig,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<SecretResolver, RuntimeError> {
    config
        .secret_providers
        .resolver(development)
        .map_err(|_| RuntimeError::SecretConfiguration)
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone as _, Utc};
    use registry_platform_config::SecretProvider;
    use registry_platform_httputil::destination::MAX_DESTINATION_OPERATION_TIMEOUT;
    use uuid::Uuid;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn completion_test_keys() -> DeliveryKeys {
        DeliveryKeys::new(DeliveryKey::new(&[b'k'; 32]).unwrap(), None).unwrap()
    }

    fn completion_config(current: &str, previous: Option<&str>) -> UrlHookDestinationConfig {
        let mut value = serde_json::json!({
            "url": "https://receiver.example.test/completions",
            "hmacSha256KeyRef": current,
        });
        if let Some(previous) = previous {
            value["previousHmacSha256KeyRef"] = serde_json::json!(previous);
        }
        serde_json::from_value(value).unwrap()
    }

    fn completion_key_file(root: &Path, name: &str, bytes: &[u8]) {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    #[test]
    fn completion_destinations_cannot_share_a_current_or_previous_signing_key() {
        let root = tempfile::tempdir().unwrap();
        completion_key_file(root.path(), "current", &[0; 32]);
        completion_key_file(root.path(), "other", &[1; 32]);
        completion_key_file(root.path(), "previous", &[0; 32]);
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let current_path = "destinations.hooks.first.hmacSha256KeyRef";
        for (destinations, second_path) in [
            (
                BTreeMap::from([
                    (
                        "first".to_owned(),
                        completion_config("secret:file/current", None),
                    ),
                    (
                        "second".to_owned(),
                        completion_config("secret:file/other", Some("secret:file/previous")),
                    ),
                ]),
                "destinations.hooks.second.previousHmacSha256KeyRef",
            ),
            (
                BTreeMap::from([
                    (
                        "first".to_owned(),
                        completion_config("secret:file/current", None),
                    ),
                    (
                        "second".to_owned(),
                        completion_config("secret:file/previous", None),
                    ),
                ]),
                "destinations.hooks.second.hmacSha256KeyRef",
            ),
        ] {
            let errors = review_completion_targets(
                &destinations,
                &secrets,
                PeerPolicy::RefuseDevelopmentPeer,
            )
            .err()
            .unwrap();
            let [error] = errors.as_slice() else {
                panic!("expected one completion key refusal");
            };
            assert_eq!(
                error.to_string(),
                format!("{current_path} and {second_path} resolve to the same key bytes. Give {second_path} its own key by writing 32 new random bytes to another secret and referencing it there.")
            );
        }

        let previous_path = "destinations.hooks.first.previousHmacSha256KeyRef";
        let destinations = BTreeMap::from([(
            "first".to_owned(),
            completion_config("secret:file/current", Some("secret:file/previous")),
        )]);
        let errors =
            review_completion_targets(&destinations, &secrets, PeerPolicy::RefuseDevelopmentPeer)
                .err()
                .unwrap();
        let [error] = errors.as_slice() else {
            panic!("expected one completion key refusal");
        };
        assert_eq!(
            error.to_string(),
            format!("{previous_path} holds the same bytes as {current_path}. To rotate, write 32 new random bytes to the secret {current_path} references and keep the old bytes behind {previous_path}.")
        );
    }

    #[test]
    fn missing_completion_signing_key_reports_its_resolution_failure() {
        assert_completion_secret_failure(
            "missing",
            registry_platform_config::SecretError::Unavailable,
        );
    }

    #[test]
    fn empty_completion_signing_key_reports_its_resolution_failure() {
        assert_completion_secret_failure(
            "empty",
            registry_platform_config::SecretError::InvalidValue,
        );
    }

    fn assert_completion_secret_failure(name: &str, reason: registry_platform_config::SecretError) {
        let root = tempfile::tempdir().unwrap();
        completion_key_file(root.path(), "empty", b"");
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let destinations = BTreeMap::from([(
            "receiver".to_owned(),
            completion_config(&format!("secret:file/{name}"), None),
        )]);
        let errors =
            review_completion_targets(&destinations, &secrets, PeerPolicy::RefuseDevelopmentPeer)
                .err()
                .unwrap();
        let [error] = errors.as_slice() else {
            panic!("expected one completion key refusal");
        };
        assert_eq!(
            error.to_string(),
            format!(
                "could not resolve destinations.hooks.receiver.hmacSha256KeyRef: {reason}. {}",
                reason.suggested_action()
            )
        );
    }

    #[test]
    fn a_65_byte_completion_signing_key_reports_its_length_and_trailing_newline() {
        let root = tempfile::tempdir().unwrap();
        let mut bytes = [b'k'; 65];
        bytes[64] = b'\n';
        completion_key_file(root.path(), "oversized", &bytes);
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let destinations = BTreeMap::from([(
            "receiver".to_owned(),
            completion_config("secret:file/oversized", None),
        )]);
        let errors =
            review_completion_targets(&destinations, &secrets, PeerPolicy::RefuseDevelopmentPeer)
                .err()
                .unwrap();
        let [error] = errors.as_slice() else {
            panic!("expected one completion key refusal");
        };
        assert!(matches!(error, CompletionKeyError::Invalid { .. }));
        let message = error.to_string();
        assert!(message.contains("destinations.hooks.receiver.hmacSha256KeyRef"));
        assert!(message.contains("65 bytes"));
        assert!(message.contains("trailing newline: true"));
    }

    #[tokio::test]
    async fn completion_acknowledgement_does_not_read_an_unfinished_body() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        for status in [200, 202, 204] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 8192];
                assert!(stream.read(&mut buffer).await.unwrap() > 0);
                stream
                    .write_all(
                        format!("HTTP/1.1 {status} Accepted\r\nContent-Length: 99999999\r\n\r\n")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
            });
            let target = ReviewCompletionTarget::for_test(
                &format!("http://{address}/completion"),
                completion_test_keys(),
                MAX_DESTINATION_OPERATION_TIMEOUT,
                3,
                Duration::from_secs(1),
                PeerPolicy::RefuseDevelopmentPeer,
            );
            let delivery = crate::LeasedReviewCompletion {
                event: registry_casework_core::ReviewCompletion {
                    event_type: registry_casework_core::ReviewCompletionType::ReviewCompleted,
                    event_id: Uuid::new_v4(),
                    request_id: Uuid::new_v4(),
                    result_id: Uuid::new_v4(),
                    completed_at: Utc::now(),
                },
                destination_id: "receiver".to_owned(),
                recipient_binding: "canary-subject".to_owned(),
            };
            let result = tokio::time::timeout(
                Duration::from_secs(30),
                deliver_review_completion(&target, &delivery),
            )
            .await;
            server.abort();
            assert!(
                result.unwrap(),
                "status {status} must acknowledge without reading the body"
            );
        }
    }
    #[tokio::test]
    async fn review_completion_delivery_is_signed_and_stable_after_lost_ack() {
        let server = MockServer::start().await;
        let event = registry_casework_core::ReviewCompletion {
            event_type: registry_casework_core::ReviewCompletionType::ReviewCompleted,
            event_id: Uuid::parse_str("11111111-1111-4111-8111-111111111111").expect("event id"),
            request_id: Uuid::parse_str("22222222-2222-4222-8222-222222222222")
                .expect("request id"),
            result_id: Uuid::parse_str("33333333-3333-4333-8333-333333333333").expect("result id"),
            completed_at: Utc
                .with_ymd_and_hms(2026, 9, 19, 12, 34, 56)
                .single()
                .expect("completion timestamp"),
        };
        Mock::given(method("POST"))
            .and(path("/completion"))
            .and(header("webhook-id", "11111111-1111-4111-8111-111111111111"))
            .and(header("registry-recipient-binding", "registry-service"))
            .and(body_json(&event))
            .respond_with(ResponseTemplate::new(503))
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/completion"))
            .and(header("webhook-id", "11111111-1111-4111-8111-111111111111"))
            .and(header("registry-recipient-binding", "registry-service"))
            .and(body_json(&event))
            .respond_with(ResponseTemplate::new(204))
            .with_priority(2)
            .expect(1)
            .mount(&server)
            .await;
        let target = ReviewCompletionTarget::for_test(
            &format!("{}/completion", server.uri()),
            completion_test_keys(),
            MAX_DESTINATION_OPERATION_TIMEOUT,
            3,
            Duration::from_secs(1),
            PeerPolicy::RefuseDevelopmentPeer,
        );
        let delivery = crate::LeasedReviewCompletion {
            event,
            destination_id: "registry-completion".to_owned(),
            recipient_binding: "registry-service".to_owned(),
        };

        assert!(!deliver_review_completion(&target, &delivery).await);
        assert!(deliver_review_completion(&target, &delivery).await);

        let attempts = server.received_requests().await.expect("recorded requests");
        let [first, second] = attempts.as_slice() else {
            panic!("expected exactly two completion attempts");
        };
        assert_eq!(first.headers["webhook-id"], second.headers["webhook-id"]);
        assert_eq!(first.body, second.body);
        for attempt in [first, second] {
            let header = |name: &str| attempt.headers[name].to_str().unwrap();
            delivery_signature::verify(
                &target.keys,
                delivery_signature::SignedContent {
                    id: header("webhook-id"),
                    timestamp: header("webhook-timestamp"),
                    signature: header("webhook-signature"),
                    body: &attempt.body,
                },
                SystemTime::now(),
                delivery_signature::DELIVERY_TOLERANCE,
            )
            .unwrap();
        }

        Mock::given(method("POST"))
            .and(path("/nonempty-success"))
            .respond_with(ResponseTemplate::new(200).set_body_string("accepted"))
            .expect(1)
            .mount(&server)
            .await;
        let nonempty_success_target = ReviewCompletionTarget::for_test(
            &format!("{}/nonempty-success", server.uri()),
            completion_test_keys(),
            MAX_DESTINATION_OPERATION_TIMEOUT,
            3,
            Duration::from_secs(1),
            PeerPolicy::RefuseDevelopmentPeer,
        );
        assert!(
            deliver_review_completion(&nonempty_success_target, &delivery).await,
            "any 2xx acknowledges completion regardless of its body"
        );
        for status in [200, 202, 204, 299] {
            assert!(completion_acknowledged(
                reqwest::StatusCode::from_u16(status).unwrap()
            ));
        }

        Mock::given(method("POST"))
            .and(path("/redirect"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/redirect-target", server.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/redirect-target"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        let redirect_target = ReviewCompletionTarget::for_test(
            &format!("{}/redirect", server.uri()),
            completion_test_keys(),
            MAX_DESTINATION_OPERATION_TIMEOUT,
            3,
            Duration::from_secs(1),
            PeerPolicy::RefuseDevelopmentPeer,
        );
        assert!(!deliver_review_completion(&redirect_target, &delivery).await);
    }

    #[tokio::test]
    async fn review_completion_signs_the_exact_bytes_it_sends() {
        use registry_platform_crypto::delivery_signature::{
            verify, SignedContent, DELIVERY_TOLERANCE,
        };

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/completion"))
            .and(header("webhook-id", "11111111-1111-4111-8111-111111111111"))
            .and(header("registry-recipient-binding", "registry-service"))
            .respond_with(
                ResponseTemplate::new(204)
                    .append_header("registry-posture", "production, development"),
            )
            .expect(2)
            .mount(&server)
            .await;
        let root = tempfile::tempdir().unwrap();
        let current_bytes = [0; 32];
        let previous_bytes = [0xff; 32];
        completion_key_file(root.path(), "current", &current_bytes);
        completion_key_file(root.path(), "previous", &previous_bytes);
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let mut configured = completion_config("secret:file/current", Some("secret:file/previous"));
        configured.url =
            registry_platform_yaml::Url::new(format!("{}/completion", server.uri())).unwrap();
        let configured = BTreeMap::from([("receiver".to_owned(), configured)]);
        let production =
            review_completion_targets(&configured, &secrets, PeerPolicy::RefuseDevelopmentPeer)
                .unwrap();
        let development =
            review_completion_targets(&configured, &secrets, PeerPolicy::AcceptDevelopmentPeer)
                .unwrap();
        let delivery = crate::LeasedReviewCompletion {
            event: registry_casework_core::ReviewCompletion {
                event_type: registry_casework_core::ReviewCompletionType::ReviewCompleted,
                event_id: Uuid::parse_str("11111111-1111-4111-8111-111111111111")
                    .expect("event id"),
                request_id: Uuid::parse_str("22222222-2222-4222-8222-222222222222")
                    .expect("request id"),
                result_id: Uuid::parse_str("33333333-3333-4333-8333-333333333333")
                    .expect("result id"),
                completed_at: Utc
                    .with_ymd_and_hms(2026, 9, 19, 12, 34, 56)
                    .single()
                    .expect("completion timestamp"),
            },
            destination_id: "registry-completion".to_owned(),
            recipient_binding: "registry-service".to_owned(),
        };

        assert!(!deliver_review_completion(&production["receiver"], &delivery).await);
        assert!(deliver_review_completion(&development["receiver"], &delivery).await);
        let received = server.received_requests().await.expect("recorded requests");
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].body, received[1].body);
        for request in &received {
            let header = |name: &str| request.headers[name].to_str().unwrap();
            let content = SignedContent {
                id: header("webhook-id"),
                timestamp: header("webhook-timestamp"),
                signature: header("webhook-signature"),
                body: &request.body,
            };
            let entries: Vec<_> = content.signature.split(' ').collect();
            assert_eq!(entries.len(), 2);
            for (signature, key_bytes) in entries.into_iter().zip([current_bytes, previous_bytes]) {
                let keys = DeliveryKeys::new(DeliveryKey::new(&key_bytes).unwrap(), None).unwrap();
                verify(
                    &keys,
                    SignedContent {
                        signature,
                        ..content
                    },
                    SystemTime::now(),
                    DELIVERY_TOLERANCE,
                )
                .unwrap();
            }
            assert_eq!(header("webhook-id"), delivery.event.event_id.to_string());
            assert_eq!(header("accept"), "application/json");
            assert_eq!(header("content-type"), "application/json");
            let names: std::collections::BTreeSet<_> = request
                .headers
                .keys()
                .map(|name| name.as_str())
                .filter(|name| !matches!(*name, "host" | "content-length" | "connection"))
                .collect();
            assert_eq!(
                names,
                std::collections::BTreeSet::from([
                    "accept",
                    "content-type",
                    "registry-recipient-binding",
                    "webhook-id",
                    "webhook-signature",
                    "webhook-timestamp",
                ])
            );
            assert!(verify(
                &completion_test_keys(),
                content,
                SystemTime::now(),
                DELIVERY_TOLERANCE,
            )
            .is_err());
        }
    }

    #[test]
    fn refused_completion_destination_precedes_signing_key_lookup() {
        let root = tempfile::tempdir().unwrap();
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
        let config: UrlHookDestinationConfig = serde_json::from_value(serde_json::json!({
            "url": "http://10.0.0.5:8080/hooks//completion",
            "transport": "private-network-plaintext",
            "allowedPrivateCidrs": ["10.0.0.0/24"],
            "hmacSha256KeyRef": "secret:file/missing-current",
            "previousHmacSha256KeyRef": "secret:file/missing-previous",
        }))
        .unwrap();
        let errors = review_completion_targets(
            &BTreeMap::from([("receiver".to_owned(), config)]),
            &secrets,
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .expect("non-canonical fixed path is refused");
        assert!(matches!(
            errors.as_slice(),
            [CompletionKeyError::Destination { path, pointer, .. }]
                if path == "destinations.hooks.receiver.url"
                    && pointer == "/destinations/hooks/receiver/url"
        ));
    }

    #[test]
    fn review_completion_targets_honour_hook_transport_and_private_cidrs() {
        let root = tempfile::tempdir().unwrap();
        completion_key_file(root.path(), "current", &[0x11; 32]);
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();

        let private: UrlHookDestinationConfig = serde_json::from_value(serde_json::json!({
            "url": "http://10.0.0.5:8080/completion",
            "transport": "private-network-plaintext",
            "allowedPrivateCidrs": ["10.0.0.0/24"],
            "hmacSha256KeyRef": "secret:file/current",
        }))
        .unwrap();
        assert!(
            review_completion_targets(
                &BTreeMap::from([("receiver".to_owned(), private)]),
                &secrets,
                PeerPolicy::RefuseDevelopmentPeer
            )
            .is_ok(),
            "private-network-plaintext with declared CIDR builds a delivery target"
        );

        let undeclared_private: UrlHookDestinationConfig =
            serde_json::from_value(serde_json::json!({
                "url": "http://10.0.0.5:8080/completion",
                "hmacSha256KeyRef": "secret:file/current",
            }))
            .unwrap();
        let errors = review_completion_targets(
            &BTreeMap::from([("receiver".to_owned(), undeclared_private)]),
            &secrets,
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .expect("private plaintext without transport declaration is refused");
        assert!(matches!(
            errors.as_slice(),
            [CompletionKeyError::Destination { path, pointer, .. }]
                if path == "destinations.hooks.receiver.url"
                    && pointer == "/destinations/hooks/receiver/url"
        ));

        let strict_tls: UrlHookDestinationConfig = serde_json::from_value(serde_json::json!({
            "url": "http://127.0.0.1:9000/completion",
            "transport": "verified-tls",
            "hmacSha256KeyRef": "secret:file/current",
        }))
        .unwrap();
        let errors = review_completion_targets(
            &BTreeMap::from([("receiver".to_owned(), strict_tls)]),
            &secrets,
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .expect("verified-tls refuses loopback http");
        assert!(matches!(
            errors.as_slice(),
            [CompletionKeyError::Destination { path, pointer, .. }]
                if path == "destinations.hooks.receiver.transport"
                    && pointer == "/destinations/hooks/receiver/transport"
        ));

        let valid_url: UrlHookDestinationConfig = serde_json::from_value(serde_json::json!({
            "url": "https://coordinator.example.org/v1/review-completions",
            "hmacSha256KeyRef": "secret:file/current",
        }))
        .unwrap();
        let errors = review_completion_targets(
            &BTreeMap::from([("coordinator_".to_owned(), valid_url)]),
            &secrets,
            PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .expect("trailing underscore hook id is refused");
        assert!(matches!(
            errors.as_slice(),
            [CompletionKeyError::Destination { path, pointer, .. }]
                if path == "destinations.hooks.coordinator_"
                    && pointer == "/destinations/hooks/coordinator_"
        ));

        for bad_path_url in [
            "https://coordinator.example.org/v1//review-completions",
            "https://coordinator.example.org/v1/review%2Dcompletions",
            "https://coordinator.example.org/v1/review;a=1",
        ] {
            let bad_path: UrlHookDestinationConfig = serde_json::from_value(serde_json::json!({
                "url": bad_path_url,
                "hmacSha256KeyRef": "secret:file/current",
            }))
            .unwrap();
            let errors = review_completion_targets(
                &BTreeMap::from([("coordinator".to_owned(), bad_path)]),
                &secrets,
                PeerPolicy::RefuseDevelopmentPeer,
            )
            .err()
            .expect("non-canonical fixed path is refused");
            assert!(matches!(
                errors.as_slice(),
                [CompletionKeyError::Destination { path, pointer, .. }]
                    if path == "destinations.hooks.coordinator.url"
                        && pointer == "/destinations/hooks/coordinator/url"
            ));
        }
    }

    #[test]
    fn a_refused_audit_secret_names_its_reference_and_the_rule_it_broke() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().expect("temporary secret root");
        std::fs::write(root.path().join("casework-audit-key"), b"key-material")
            .expect("write audit secret");
        std::fs::set_permissions(
            root.path().join("casework-audit-key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("set mode");
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");

        let error = resolve_audit_secret(&secrets, "secret:file/casework-audit-key")
            .expect_err("a group-readable audit secret is refused");

        let message = error.to_string();
        assert!(
            !message.contains("secret:file/casework-audit-key"),
            "the failure repeats the reference: {message}"
        );
        assert!(
            message.contains("0400 or 0600"),
            "the failure does not name the mode rule: {message}"
        );
        assert!(
            !message.contains("key-material"),
            "the failure echoes the resolved secret: {message}"
        );
    }

    #[test]
    fn a_literal_audit_secret_is_redacted_while_the_field_and_grammar_are_named() {
        let root = tempfile::tempdir().expect("temporary secret root");
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");
        let literal_secret = "literal-audit-credential-canary";

        let error = resolve_audit_secret(&secrets, literal_secret)
            .expect_err("a literal credential is not a secret reference");

        let message = error.to_string();
        assert!(
            message.contains("audit.hashKeyRef")
                && message.contains("secret:env/NAME or secret:file/name"),
            "the failure does not name the field and reference grammar: {message}"
        );
        assert!(
            !message.contains(literal_secret),
            "the failure renders the literal credential: {message}"
        );
    }

    #[tokio::test]
    async fn shutdown_pending_at_start_runs_neither_worker() {
        // Reserved, so nothing but this listener can keep the address.
        let port = registry_platform_testing::ReservedPort::new();
        let addr = port.address();
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        let result = serve_with_workers(
            (listener, axum::Router::new()),
            None,
            tokio::sync::watch::channel(false).0,
            std::future::ready(()),
            vec![
                (
                    "maintenance",
                    Box::pin(async { panic!("maintenance started after stop") }),
                ),
                (
                    "completion",
                    Box::pin(async { panic!("completion started after stop") }),
                ),
            ],
            Duration::from_secs(1),
        )
        .await;
        result.expect("stop before startup is clean");
        let _rebound = tokio::net::TcpListener::bind(addr).await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_reports_a_stuck_worker_and_drops_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (finish, mut stop) = tokio::sync::watch::channel(false);
        let (started, shutdown) = tokio::sync::oneshot::channel();
        let (held, mut released) = tokio::sync::oneshot::channel::<()>();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            serve_with_workers(
                (listener, axum::Router::new()),
                None,
                finish,
                async move { shutdown.await.unwrap() },
                vec![
                    (
                        "maintenance",
                        Box::pin(async move {
                            started.send(()).unwrap();
                            let _held = held;
                            std::future::pending().await
                        }),
                    ),
                    (
                        "completion",
                        Box::pin(async move { stop.changed().await.unwrap() }),
                    ),
                ],
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("the host must stop waiting for a stuck worker");
        assert!(result.unwrap_err().to_string().contains("shutdown"));
        assert!(matches!(
            released.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
    }

    #[tokio::test]
    async fn a_panicking_background_worker_stops_the_listener() {
        let (stopped, mut stops) = mpsc::channel(2);
        supervise("clock", stopped.clone(), async {
            panic!("the clock worker panicked")
        })
        .await
        .expect_err("the panic is reported to the host");
        supervise("synchronization", stopped, async {})
            .await
            .expect_err("the worker returned before the stop request");
        assert_eq!(stops.recv().await, Some("clock"));
        tokio::time::timeout(Duration::from_secs(30), worker_stop(stops))
            .await
            .expect("the listener stops after a background worker stops");
    }

    #[tokio::test]
    async fn a_panic_during_drain_still_reaches_the_host() {
        let (stopped, stops) = mpsc::channel(1);
        drop(stops);
        let draining = supervise("draining", stopped.clone(), async {
            panic!("worker failed while stopping")
        });
        let clean = supervise("finished", stopped, async {});
        assert!(matches!(draining.await, Err(RuntimeError::WorkerStopped)));
        assert!(clean.await.is_ok());
    }

    #[tokio::test]
    async fn shutdown_stops_workers_and_metrics_before_the_api_finishes_draining() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::sync::{oneshot, watch, Notify};

        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = api.local_addr().unwrap();
        // Reserved, so nothing but this listener can keep the address.
        let metrics_port = registry_platform_testing::ReservedPort::new();
        let metrics_address = metrics_port.address();
        let metrics = TcpListener::bind(metrics_address).await.unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let app = axum::Router::new().route(
            "/",
            axum::routing::get({
                let entered = entered.clone();
                let release = release.clone();
                move || async move {
                    entered.notify_one();
                    release.notified().await;
                    "finished"
                }
            }),
        );
        let (finish, _) = watch::channel(false);
        let (stopped, stops) = mpsc::channel(2);
        let workers = ["maintenance", "review completion delivery"].map(|name| {
            let mut stop = finish.subscribe();
            tokio::spawn(supervise(name, stopped.clone(), async move {
                stop.changed().await.unwrap();
                assert!(*stop.borrow());
            }))
        });
        drop(stopped);
        let (stop, shutdown) = oneshot::channel();
        let served = tokio::spawn(serve_until_worker_stops(
            api,
            app,
            Some((metrics, axum::Router::new())),
            stops,
            finish,
            async move { shutdown.await.unwrap() },
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: api\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), entered.notified())
            .await
            .expect("the request entered its handler");
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            for worker in workers {
                worker.await.unwrap().unwrap();
            }
            while TcpListener::bind(metrics_address).await.is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("workers and metrics stop before the API finishes draining");
        assert!(!served.is_finished());
        release.notify_one();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(30), async {
            client.read_to_string(&mut response).await.unwrap();
            served.await.unwrap().unwrap();
        })
        .await
        .expect("the admitted request completes before shutdown returns");
        assert!(response.ends_with("finished"));
    }

    #[tokio::test]
    async fn requested_shutdown_is_distinct_from_worker_failure() {
        // Reserved, so nothing but this listener can keep the address.
        let port = registry_platform_testing::ReservedPort::new();
        let address = port.address();
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let (_sender, stops) = mpsc::channel(1);
        tokio::time::timeout(
            Duration::from_secs(30),
            serve_until_worker_stops(
                listener,
                axum::Router::new(),
                None,
                stops,
                tokio::sync::watch::channel(false).0,
                std::future::ready(()),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let _rebound = tokio::net::TcpListener::bind(address).await.unwrap();
    }

    #[tokio::test]
    async fn a_stopped_worker_ends_the_process_with_an_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local listener");
        let (stopped, stops) = mpsc::channel(1);
        stopped
            .send("clock")
            .await
            .expect("report a stopped worker");
        let served = tokio::time::timeout(
            Duration::from_secs(30),
            serve_until_worker_stops(
                listener,
                axum::Router::new(),
                None,
                stops,
                tokio::sync::watch::channel(false).0,
                std::future::pending(),
            ),
        )
        .await
        .expect("the listener stops after a background worker stops");
        assert!(matches!(served, Err(RuntimeError::WorkerStopped)));
    }

    #[tokio::test]
    async fn the_metrics_listener_serves_beside_the_api_and_stops_with_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local listener");
        // Reserved, so nothing else answers on it once the listeners stop.
        let metrics_port = registry_platform_testing::ReservedPort::new();
        let metrics_address = metrics_port.address();
        let metrics = tokio::net::TcpListener::bind(metrics_address)
            .await
            .expect("bind a local metrics listener");
        let metrics_app =
            axum::Router::new().route("/version", axum::routing::get(|| async { "ok" }));
        let (stopped, stops) = mpsc::channel(1);
        let served = tokio::spawn(serve_until_worker_stops(
            listener,
            axum::Router::new(),
            Some((metrics, metrics_app)),
            stops,
            tokio::sync::watch::channel(false).0,
            std::future::pending(),
        ));

        let mut stream = tokio::net::TcpStream::connect(metrics_address)
            .await
            .expect("reach the metrics listener");
        stream
            .write_all(b"GET /version HTTP/1.1\r\nhost: metrics\r\nconnection: close\r\n\r\n")
            .await
            .expect("send a request");
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .await
            .expect("read the response");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("ok"), "{response}");

        stopped
            .send("clock")
            .await
            .expect("report a stopped worker");
        let served = tokio::time::timeout(Duration::from_secs(30), served)
            .await
            .expect("the listeners stop after a background worker stops")
            .expect("the serving task completes");
        assert!(matches!(served, Err(RuntimeError::WorkerStopped)));
        assert!(
            tokio::net::TcpStream::connect(metrics_address)
                .await
                .is_err(),
            "the metrics listener closes with the API listener"
        );
    }

    #[test]
    fn serve_accepts_posture_in_both_positions() {
        for args in [
            [
                "casework",
                "--runtime-config",
                "/runtime.yaml",
                "--posture",
                "development",
                "serve",
            ],
            [
                "casework",
                "--runtime-config",
                "/runtime.yaml",
                "serve",
                "--posture",
                "development",
            ],
        ] {
            let parsed = command().try_get_matches_from(args).unwrap();
            assert_eq!(
                parsed.get_one::<String>("posture").map(String::as_str),
                Some("development")
            );
        }
    }

    #[test]
    fn serve_is_the_only_subcommand() {
        let command = command();
        let names: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        assert_eq!(names, ["serve"]);
    }

    #[test]
    fn operational_log_level_is_a_closed_vocabulary() {
        assert_eq!(
            operational_log_level(None).expect("default log level"),
            LevelFilter::INFO
        );
        assert_eq!(
            operational_log_level(Some("info")).expect("info level"),
            LevelFilter::INFO
        );
        assert_eq!(
            operational_log_level(Some("warn")).expect("warn level"),
            LevelFilter::WARN
        );
        assert_eq!(
            operational_log_level(Some("error")).expect("error level"),
            LevelFilter::ERROR
        );
        assert!(operational_log_level(Some("debug")).is_err());
        assert!(operational_log_level(Some("trace")).is_err());
        assert!(operational_log_level(Some("registry_casework=trace")).is_err());
        assert!(operational_log_level(Some("")).is_err());
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("[platform.activation.posture-mismatch] {}\n  next: {}", crate::activation::posture_mismatch(*.0).0, crate::activation::posture_mismatch(*.0).1)]
    ActivationPostureMismatch(Posture),
    #[error("the Casework command arguments are invalid")]
    Arguments,
    #[error("the Casework shutdown signal handler could not be installed: {0}")]
    Signal(#[source] std::io::Error),
    #[error(transparent)]
    Config(#[from] crate::RuntimeConfigError),
    /// The runtime file refused at startup, with every finding at its
    /// position in the file.
    #[error("the Casework runtime configuration was refused")]
    ConfigurationRefused(registry_platform_yaml::Report),
    #[error("the Casework project is invalid")]
    Project(#[from] registry_casework_core::ConfigLoadError),
    #[error(
        "the Casework secret-provider configuration is invalid; \
         secretProviders.file.root must be an absolute path"
    )]
    SecretConfiguration,
    #[error("the Casework review-context provider {0} is not configured for its declared capability and export")]
    ContextProviderConfiguration(String),
    /// Each line pair names what needs the capability and how to fix it.
    #[error("the Casework project needs review context its BReg source does not serve{0}")]
    UnservedContextCapability(String),
    #[error(
        "no Casework package has been applied to this database; run `caseworkctl plan --runtime-config FILE` then `caseworkctl apply --runtime-config FILE`"
    )]
    NotActivated,
    #[error("{}", crate::database_id_mismatch_message())]
    DatabaseIdMismatch,
    #[error(
        "the active Casework package in this database is {active}, not the configured package {configured}; run `caseworkctl plan --runtime-config FILE` then `caseworkctl apply --runtime-config FILE`"
    )]
    PackageNotActive { active: String, configured: String },
    /// `fix` names what to do: reassign the objects, revoke the privileges,
    /// or drop the triggers that give the runtime role that authority, or,
    /// when a privilege apply issues or revokes gives it, rerun apply.
    #[error(
        "the active Casework package was applied split-role, but the runtime credential can now write the activation ledger; {fix}"
    )]
    RoleModeWeakened { fix: String },
    /// Reassigning a Casework object back to the migration role also takes
    /// away the grants apply issued the runtime role on it, and a runtime
    /// credential rotated to a separate role since the last apply holds none.
    #[error(
        "the Casework runtime role cannot write the activation ledger but does not hold the grants a split-role apply issues it; run `caseworkctl apply --runtime-config FILE` to issue them"
    )]
    RuntimeGrantsMissing,
    #[error("the Casework audit destination could not be initialized")]
    Audit,
    #[error("the Casework audit destination could not be initialized: {0}")]
    AuditSecret(String),
    #[error("the Casework audit destination could not be opened: {0}")]
    AuditDestination(String),
    #[error(transparent)]
    CompletionKey(#[from] CompletionKeyError),
    #[error("the task hooks could not be activated: {0}")]
    TaskHooks(#[from] crate::TaskHookActivationError),
    #[error("the CASEWORK_LOG level is invalid; it must be one of error, warn, or info")]
    Logging,
    #[error(transparent)]
    Store(#[from] crate::StoreError),
    #[error(transparent)]
    Service(#[from] crate::ServiceError),
    #[error("the Casework listener failed")]
    Listen(#[source] std::io::Error),
    #[error("the Casework metrics listener at metricsListener.bind failed")]
    MetricsListen(#[source] std::io::Error),
    #[error("a Casework background worker stopped")]
    WorkerStopped,
    #[error("Casework shutdown timed out with work in flight. Check the audit journal and completion backlog before retrying.")]
    ShutdownTimeout,
    /// The configured issuers could not form one issuer set. The runtime file
    /// check refuses each cause first, so this is not expected after it.
    #[error("the configured issuers could not form an issuer set: {0}")]
    IssuerSet(#[source] registry_platform_oidc::IssuerSetError),
}

/// A value-free refusal of a configured completion signing key.
#[derive(Debug, Error)]
pub enum CompletionKeyError {
    #[error("could not resolve {path}: {reason}. {}", reason.suggested_action())]
    Unavailable {
        path: String,
        #[source]
        reason: SecretError,
    },
    #[error("{path} has {length} bytes (trailing newline: {trailing_newline}). {source}")]
    Invalid {
        path: String,
        length: usize,
        trailing_newline: bool,
        source: delivery_signature::DeliveryKeyError,
    },
    #[error("{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there.")]
    Repeated { first: String, second: String },
    #[error("{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}.")]
    PreviousEqualsCurrent { current: String, previous: String },
    #[error("{path} violates outbound destination policy: {reason}")]
    Destination {
        path: String,
        pointer: String,
        reason: String,
        suggested_action: &'static str,
    },
}

impl RuntimeError {
    /// The reader's report when startup refused the runtime file or the
    /// Casework project, so `casework` prints its CFG-DIAG-2 lines unchanged
    /// after its own one-sentence refusal.
    #[must_use]
    pub fn configuration_report(&self) -> Option<&registry_platform_yaml::Report> {
        match self {
            Self::ConfigurationRefused(report)
            | Self::Project(registry_casework_core::ConfigLoadError::Refused(report))
            | Self::Config(crate::RuntimeConfigError::Project(
                registry_casework_core::ConfigLoadError::Refused(report),
            )) => Some(report),
            _ => None,
        }
    }
}
