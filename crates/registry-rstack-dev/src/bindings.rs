// SPDX-License-Identifier: Apache-2.0
//! Run-local bindings between the products of one development run: BReg and
//! Casework, the Coordinator's Casework review producer and BReg client,
//! Documents mandate checks, and the scoped product identities of functions
//! served by the preview.
//!
//! The token endpoint exists only for one development run. It accepts the
//! machine identities the plan explicitly binds, verifies their private-key
//! JWT assertions, and mints the same bounded product token a named test person
//! would receive. Keys, tokens, and assertion identifiers never enter reports
//! or logs.

use anyhow::{ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use registry_platform_config::SecretReference;
use registry_platform_crypto::{
    generate_private_jwk,
    jws::{parse_compact_jws, JwsLimits},
    parse_json_strict, GeneratedKeyAlgorithm, PrivateJwk, PublicJwk, SigningAlgorithm,
};
use registry_platform_httputil::{validate_requested_scopes, PrivateKeyJwtConfig, TokenError};
use registry_platform_yaml::LocalId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{btree_map::Entry, BTreeMap, BTreeSet},
    net::TcpListener,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

use super::{
    clock,
    issuer::Issuer,
    plan::{self, Plan, Product, TestPerson},
    preview::FunctionServiceProducts,
    write_private, RunInput,
};

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The header type RFC 10070 section 4 gives a client assertion. The endpoint
/// also accepts the generic `JWT` type, because that section recommends
/// against refusing an assertion that is not explicitly typed.
const CLIENT_ASSERTION_TYP: &str = "client-authentication+jwt";
const FORM_LIMIT: usize = 16 * 1024;
const ASSERTION_LIMIT: usize = 12 * 1024;
const ASSERTION_LIFETIME_SECONDS: u64 = 300;
const TOKEN_LIFETIME_SECONDS: u64 = 300;
/// How long stop lets the token endpoint finish requests already in progress.
const TOKEN_SERVER_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const CLOCK_LEEWAY_SECONDS: u64 = 5;

/// Run-local connections between products. The BReg and Casework bindings require both products; the Coordinator review producer requires Coordinator and Casework.
#[derive(Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Bindings {
    /// Connects BReg to Casework as a review authority. BReg authenticates to Casework as a machine identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) breg_review_authority: Option<BregReviewAuthority>,
    /// Connects Casework to BReg as a context provider. Casework authenticates to BReg as a machine identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) casework_context_provider: Option<CaseworkContextProvider>,
    /// Connects the Coordinator to Casework as one trusted review producer. The Coordinator authenticates to Casework as a machine identity, and Casework wakes its waiting run through a completion hook. Development runs only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) coordinator_review_producer: Option<CoordinatorReviewProducer>,
    /// Gives one Coordinator BReg connection a machine identity on the run's token endpoint, with exactly one test person's BReg grant. BReg's own access profile and Action rules decide every call. Development runs only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) coordinator_breg_client: Option<CoordinatorBregClient>,
    /// Connects Evidence to the run's BReg with a dedicated lookup-only machine identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) evidence_source: Option<EvidenceSource>,
}

/// A named OAuth connection in the Evidence project's local target.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct EvidenceSource {
    /// Connection name in local-target.yaml.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) connection: String,
    /// Dedicated service identity in people.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) identity: String,
}

/// One Coordinator `breg` connection the run authenticates as one test
/// person. The person's BReg grant is the only source of the connection's
/// profile and scopes; nothing in dev.yaml adds to them.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CoordinatorBregClient {
    /// The Coordinator `runtime.yaml` connection of type `breg`, without task authority.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) connection: String,
    /// Name of the test person, in `people`, whose BReg grant the Coordinator uses.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) identity: String,
}

/// The Coordinator's Casework review producer connection that the run binds
/// to Casework. Casework trusts exactly the producer the connection names, for
/// the run issuer, only when its pinned issuer, profile and subject match the
/// guards; nothing here widens what Casework trusts.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct CoordinatorReviewProducer {
    /// The Coordinator `runtime.yaml` connection of type `casework-review-producer`. Its `producer` names the Casework trusted producer.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) connection: String,
    /// The Casework trusted producer in `casework.yaml`. It must be the producer the connection names.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) producer: String,
    /// Name of the test person, in `people`, whose Casework grant the Coordinator uses to authenticate. Its profile and subject are the producer's.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) identity: String,
    /// The completion `destinationId` the producer names in `casework.yaml`. The run binds it to the Coordinator's completion endpoint with a per-run key.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) completion_destination: String,
    /// The exact source guards for binding this producer to the synthetic run issuer. It has no initiator guard.
    pub(super) run_issuer_binding: ProducerIssuerBinding,
}

/// A BReg review authority that the run connects to Casework.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct BregReviewAuthority {
    /// Local identifier of the review authority. Omit it to use the exact review wiring of the sibling service.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) id: String,
    /// Local identifier of the review producer.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) producer: String,
    /// Name of the test person, in `people`, whose Casework grant BReg uses to authenticate. That grant needs at least one scope.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) identity: String,
    /// Explicit exact source guards for binding this existing producer to the synthetic run issuer.
    #[serde(
        default,
        rename = "runIssuerBinding",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) run_issuer_binding: Option<RunIssuerBinding>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RunIssuerBinding {
    pub producer: RunProducer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<RunInitiator>,
}
/// The run issuer guards of a binding that rebinds a producer only, never an
/// initiator.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ProducerIssuerBinding {
    pub producer: RunProducer,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RunProducer {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub expected_issuer: String,
    pub expected_profile: String,
    pub expected_subject: String,
}
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RunInitiator {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub expected_issuer: String,
    pub trust: RunInitiatorTrust,
}
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) enum RunInitiatorTrust {
    #[serde(rename = "run-test-people")]
    RunTestPeople,
}

/// A Casework context provider that the run connects to BReg.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(super) struct CaseworkContextProvider {
    /// Local identifier of the context provider. Omit it to use the exact review wiring of the sibling service.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) id: String,
    /// Name of the test person, in `people`, whose BReg grant Casework uses to authenticate. That grant needs at least one scope.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) identity: String,
    /// Local identifier of the BReg Action that the provider pairs with. Omit it to use the exact review wiring of the sibling service.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub(super) action: String,
    /// Binding key projected from the Casework package when it differs from the provider ID.
    #[serde(
        default,
        rename = "deploymentRef",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub(super) deployment_ref: Option<String>,
}

impl CaseworkContextProvider {
    pub(super) fn deployment_ref(&self) -> &str {
        self.deployment_ref.as_deref().unwrap_or(&self.id)
    }
}

impl Bindings {
    pub(super) fn binds_run_issuer(&self) -> bool {
        self.breg_review_authority
            .as_ref()
            .is_some_and(|binding| binding.run_issuer_binding.is_some())
            || self.coordinator_review_producer.is_some()
    }

    pub(super) fn names_identity(&self, alias: &str) -> bool {
        [
            self.breg_review_authority
                .as_ref()
                .map(|binding| &binding.identity),
            self.casework_context_provider
                .as_ref()
                .map(|binding| &binding.identity),
            self.coordinator_review_producer
                .as_ref()
                .map(|binding| &binding.identity),
            self.coordinator_breg_client
                .as_ref()
                .map(|binding| &binding.identity),
            self.evidence_source
                .as_ref()
                .map(|binding| &binding.identity),
        ]
        .into_iter()
        .flatten()
        .any(|identity| identity == alias)
    }

    pub(super) fn validate(&self, plan: &Plan) -> plan::SemanticResult<()> {
        if let Some(binding) = &self.coordinator_review_producer {
            validate_coordinator_review_producer(plan, binding)?;
        }
        if let Some(binding) = &self.coordinator_breg_client {
            validate_coordinator_breg_client(plan, binding)?;
        }
        if let Some(binding) = &self.evidence_source {
            binding.validate(plan)?;
        }
        if self.breg_review_authority.is_none() && self.casework_context_provider.is_none() {
            return Ok(());
        }
        plan::require(
            product_position(plan, Product::Breg).is_some()
                && product_position(plan, Product::Casework).is_some(),
            "/bindings",
            "Run-local bindings require both BReg and Casework products.",
            "Add both products to products, or remove bindings.",
        )?;

        if let Some(binding) = &self.breg_review_authority {
            plan::require(
                plan::identifier(&binding.id),
                "/bindings/bregReviewAuthority/id",
                "The BReg review authority ID must be a local identifier.",
                "Set id to a lowercase local identifier of at most 64 characters.",
            )?;
            plan::require(
                plan::identifier(&binding.producer),
                "/bindings/bregReviewAuthority/producer",
                "The BReg review producer must be a local identifier.",
                "Set producer to a lowercase local identifier of at most 64 characters.",
            )?;
            require_machine_person(
                plan,
                &binding.identity,
                Product::Casework,
                "/bindings/bregReviewAuthority/identity",
            )?;
        }
        if let Some(binding) = &self.casework_context_provider {
            plan::require(
                plan::identifier(&binding.id),
                "/bindings/caseworkContextProvider/id",
                "The Casework context provider ID must be a local identifier.",
                "Set id to a lowercase local identifier of at most 64 characters.",
            )?;
            plan::require(
                plan::identifier(&binding.action),
                "/bindings/caseworkContextProvider/action",
                "The Casework context provider action must be a local identifier.",
                "Set action to a lowercase local identifier of at most 64 characters.",
            )?;
            require_machine_person(
                plan,
                &binding.identity,
                Product::Breg,
                "/bindings/caseworkContextProvider/identity",
            )?;
        }
        Ok(())
    }
}

const COORDINATOR_BREG_CLIENT: &str = "/bindings/coordinatorBregClient";

const EVIDENCE_SOURCE: &str = "/bindings/evidenceSource";
const EVIDENCE_CONNECTION: &str = "/bindings/evidenceSource/connection";
const EVIDENCE_IDENTITY: &str = "/bindings/evidenceSource/identity";

impl EvidenceSource {
    pub(super) fn validate_products<Person>(
        &self,
        plan: &Plan<Person>,
    ) -> plan::SemanticResult<()> {
        let singleton = |product| {
            let mut matching = plan
                .products
                .iter()
                .filter(|entry| entry.product == product);
            matching.next().is_some_and(|entry| entry.id.is_none()) && matching.next().is_none()
        };
        plan::require(
            singleton(Product::Breg) && singleton(Product::Evidence),
            EVIDENCE_SOURCE,
            "The Evidence source binding requires exactly one Evidence project and one BReg project.",
            "Declare one project of each product in service.yaml.",
        )?;
        plan::require(
            plan.preview
                .as_ref()
                .is_none_or(|preview| preview.actors.is_some()),
            EVIDENCE_SOURCE,
            "The Evidence source binding requires actors when using a preview.",
            "Use preview.actors or remove the preview.",
        )?;
        plan::require(
            plan.jwks_uri().is_none(),
            EVIDENCE_SOURCE,
            "The Evidence source binding needs the run's own key set.",
            "Remove externalJwksUri or remove bindings.evidenceSource.",
        )?;
        plan::require(
            plan::identifier(&self.connection),
            EVIDENCE_CONNECTION,
            "The connection name must be a local identifier.",
            "Name the connection in the Evidence project's local-target.yaml.",
        )
    }

    fn validate(&self, plan: &Plan) -> plan::SemanticResult<()> {
        self.validate_products(plan)?;
        let person =
            require_machine_person(plan, &self.identity, Product::Breg, EVIDENCE_IDENTITY)?;
        let grant = &person.grants[&Product::Breg];
        plan::require(
            person.grants.len() == 1
                && grant.additional_profiles.is_empty()
                && grant
                    .claims
                    .get("registry_actor_kind")
                    .and_then(Value::as_str)
                    == Some("service"),
            EVIDENCE_IDENTITY,
            "The Evidence source needs a service identity with one BReg lookup profile.",
            "Assign only the dedicated BReg source role to this person.",
        )?;
        let shared_binding = [
            plan.bindings
                .breg_review_authority
                .as_ref()
                .map(|b| b.identity.as_str()),
            plan.bindings
                .casework_context_provider
                .as_ref()
                .map(|b| b.identity.as_str()),
            plan.bindings
                .coordinator_review_producer
                .as_ref()
                .map(|b| b.identity.as_str()),
            plan.bindings
                .coordinator_breg_client
                .as_ref()
                .map(|b| b.identity.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|alias| alias == self.identity);
        plan::require(
            !shared_binding
                && !plan.people.iter().any(|(alias, other)| alias != &self.identity && other.client == person.client)
                && !plan.preview.iter().flat_map(|preview| preview.actor_names()).any(|alias| alias == self.identity),
            EVIDENCE_IDENTITY,
            "The Evidence source identity and client must be dedicated to this binding.",
            "Use a client no other person uses and an identity no other binding or preview actor uses.",
        )
    }
}

fn validate_coordinator_breg_client(
    plan: &Plan,
    binding: &CoordinatorBregClient,
) -> plan::SemanticResult<()> {
    plan::require(
        product_position(plan, Product::Coordinator).is_some()
            && product_position(plan, Product::Breg).is_some(),
        "/bindings",
        "The Coordinator BReg client binding requires the Coordinator and BReg products.",
        "Add both products to products, or remove bindings.coordinatorBregClient.",
    )?;
    plan::require(
        plan::identifier(&binding.connection),
        &format!("{COORDINATOR_BREG_CLIENT}/connection"),
        "The value must be a local identifier.",
        "Set it to a lowercase local identifier of at most 64 characters.",
    )?;
    require_machine_person(
        plan,
        &binding.identity,
        Product::Breg,
        &format!("{COORDINATOR_BREG_CLIENT}/identity"),
    )?;
    // BReg attributes every Coordinator call to this person, so no other
    // binding or preview actor may act as it.
    let shared = [
        plan.bindings
            .breg_review_authority
            .as_ref()
            .map(|other| other.identity.as_str()),
        plan.bindings
            .casework_context_provider
            .as_ref()
            .map(|other| other.identity.as_str()),
        plan.bindings
            .coordinator_review_producer
            .as_ref()
            .map(|other| other.identity.as_str()),
    ]
    .into_iter()
    .flatten()
    .chain(
        plan.preview
            .iter()
            .flat_map(|preview| preview.actor_names()),
    )
    .any(|other| other == binding.identity);
    plan::require(
        !shared,
        &format!("{COORDINATOR_BREG_CLIENT}/identity"),
        "The Coordinator's BReg identity must be a dedicated machine person that no other binding or preview actor uses.",
        "Declare a separate test person for the Coordinator's BReg grant.",
    )?;
    // The run-local token endpoint signs with the run's key, which BReg
    // trusts only through the run's own key set.
    plan::require(
        plan.jwks_uri().is_none(),
        COORDINATOR_BREG_CLIENT,
        "The Coordinator BReg client binding needs the run's own key set, so it cannot use externalJwksUri.",
        "Remove externalJwksUri, or remove bindings.coordinatorBregClient.",
    )
}

const COORDINATOR_PRODUCER: &str = "/bindings/coordinatorReviewProducer";

fn validate_coordinator_review_producer(
    plan: &Plan,
    binding: &CoordinatorReviewProducer,
) -> plan::SemanticResult<()> {
    plan::require(
        product_position(plan, Product::Coordinator).is_some()
            && product_position(plan, Product::Casework).is_some(),
        "/bindings",
        "The Coordinator review producer binding requires the Coordinator and Casework products.",
        "Add both products to products, or remove bindings.coordinatorReviewProducer.",
    )?;
    // Two machine identities never act as one Casework producer.
    plan::require(
        plan.bindings
            .breg_review_authority
            .as_ref()
            .is_none_or(|other| other.producer != binding.producer),
        &format!("{COORDINATOR_PRODUCER}/producer"),
        "The BReg review authority binding already binds this Casework producer.",
        "Bind a separate trusted producer for the Coordinator.",
    )?;
    for (member, value) in [
        ("connection", &binding.connection),
        ("producer", &binding.producer),
        ("completionDestination", &binding.completion_destination),
    ] {
        plan::require(
            plan::identifier(value),
            &format!("{COORDINATOR_PRODUCER}/{member}"),
            "The value must be a local identifier.",
            "Set it to a lowercase local identifier of at most 64 characters.",
        )?;
    }
    require_machine_person(
        plan,
        &binding.identity,
        Product::Casework,
        &format!("{COORDINATOR_PRODUCER}/identity"),
    )
    .map(|_| ())
}

fn product_position(plan: &Plan, product: Product) -> Option<usize> {
    plan.products
        .iter()
        .position(|entry| entry.product == product)
}

fn require_machine_person<'a>(
    plan: &'a Plan,
    alias: &str,
    product: Product,
    field: &str,
) -> plan::SemanticResult<&'a TestPerson> {
    plan::require(
        plan::identifier(alias),
        field,
        "The binding identity must be a test person alias.",
        "Set identity to a lowercase local identifier naming a test person.",
    )?;
    plan::require(
        plan.people.contains_key(alias),
        field,
        "The binding identity does not name a test person.",
        "Set identity to the alias of a test person in people.",
    )?;
    let person = &plan.people[alias];
    let Some(grant) = person.grants.get(&product) else {
        return plan::refuse(
            field,
            &format!(
                "The binding identity must name a person with a {} grant.",
                product.name()
            ),
            &format!(
                "Add a {} grant to the named test person or choose another identity.",
                product.name()
            ),
        );
    };
    // The bound product requests exactly these scopes through the shared OAuth
    // client, which would refuse a list it cannot send only once the run starts.
    if let Err(error) = validate_requested_scopes(&grant.scopes) {
        let reason = match error {
            TokenError::Configuration { reason } => reason.to_owned(),
            other => other.to_string(),
        };
        return plan::refuse(
            &roles_field(alias),
            &format!("The bound product could not request these scopes: {reason}."),
            "Assign roles whose profiles supply between 1 and 32 distinct scopes that encode within 4096 bytes.",
        );
    }
    Ok(person)
}

struct ServerExitGuard {
    thread_name: &'static str,
    alive: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
}

impl Drop for ServerExitGuard {
    fn drop(&mut self) {
        if thread::panicking() {
            let message = "server thread panicked".to_owned();
            eprintln!("{}: {message}", self.thread_name);
            if let Ok(mut slot) = self.error.lock() {
                slot.get_or_insert(message);
            }
        }
        self.alive.store(false, Ordering::Relaxed);
    }
}

struct SpawnedServer {
    alive: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl SpawnedServer {
    fn start(thread_name: &'static str, listener: TcpListener, app: Router) -> Result<Self> {
        let alive = Arc::new(AtomicBool::new(true));
        let server_alive = alive.clone();
        let error = Arc::new(Mutex::new(None));
        let server_error = error.clone();
        let guard_error = error.clone();
        let record_error = move |message: String| {
            eprintln!("{thread_name}: {message}");
            if let Ok(mut slot) = server_error.lock() {
                *slot = Some(message);
            }
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) =
            std::sync::mpsc::sync_channel::<std::result::Result<(), String>>(1);
        let server_thread =
            thread::Builder::new()
                .name(thread_name.to_owned())
                .spawn(move || {
                    let _exit_guard = ServerExitGuard {
                        thread_name,
                        alive: server_alive,
                        error: guard_error,
                    };
                    let runtime = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(err) => {
                            let message = format!("cannot build server runtime: {err}");
                            record_error(message.clone());
                            let _ = ready_tx.send(Err(message));
                            return;
                        }
                    };
                    runtime.block_on(async move {
                        let listener = match tokio::net::TcpListener::from_std(listener) {
                            Ok(listener) => listener,
                            Err(err) => {
                                let message = format!("cannot adopt loopback listener: {err}");
                                record_error(message.clone());
                                let _ = ready_tx.send(Err(message));
                                return;
                            }
                        };
                        if ready_tx.send(Ok(())).is_err() {
                            return;
                        }
                        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
                        let server = async move {
                            if let Err(err) = axum::serve(listener, app)
                                .with_graceful_shutdown(async move {
                                    let _ = drain_rx.await;
                                })
                                .await
                            {
                                record_error(format!("server exited with error: {err}"));
                            }
                        };
                        tokio::pin!(server);
                        tokio::select! {
                            () = &mut server => return,
                            _ = shutdown_rx => {}
                        }
                        let _ = drain_tx.send(());
                        // A client that never finishes its request must not hold up
                        // stop; whatever is still open after the grace is dropped.
                        let _ = tokio::time::timeout(TOKEN_SERVER_SHUTDOWN_GRACE, server).await;
                    });
                    runtime.shutdown_timeout(TOKEN_SERVER_SHUTDOWN_GRACE);
                })?;
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(message)) => {
                let _ = server_thread.join();
                return Err(super::operational(anyhow::anyhow!(
                    "{thread_name}: {message}"
                )));
            }
            Err(err) => {
                let _ = shutdown_tx.send(());
                let _ = server_thread.join();
                let message = error
                    .lock()
                    .ok()
                    .and_then(|slot| slot.clone())
                    .unwrap_or_else(|| format!("server did not initialize: {err}"));
                return Err(super::operational(anyhow::anyhow!(
                    "{thread_name}: {message}"
                )));
            }
        }
        Ok(Self {
            alive,
            error,
            shutdown: Some(shutdown_tx),
            thread: Some(server_thread),
        })
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    fn error(&self) -> Option<String> {
        self.error.lock().ok().and_then(|slot| slot.clone())
    }
}

impl Drop for SpawnedServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) struct TokenServer {
    pub(super) endpoint: String,
    _server: SpawnedServer,
}

const BREG_REVIEW_CLIENT: &str = "breg-review-client";
const COORDINATOR_REVIEW_CLIENT: &str = "coordinator-review-client";
const COORDINATOR_BREG_CLIENT_FILE: &str = "coordinator-breg-client";
/// The run file holding the HMAC key Casework signs a Coordinator review
/// completion with and the Coordinator verifies it with.
pub(super) const COORDINATOR_COMPLETION_KEY: &str = "coordinator-review-completion-key";
/// The Coordinator's review completion route, as `registry-review-protocol`
/// declares it. rstack dev depends on no product protocol crate.
pub(super) const REVIEW_COMPLETIONS_PATH: &str = "/v1/review-completions";
const CASEWORK_CONTEXT_CLIENT: &str = "casework-context-client";

// A singleton register has the native project key "breg". The selected
// grant retains the authored ID that Documents uses in either plan shape.
fn mandate_bindings(plan: &Plan) -> impl Iterator<Item = (&LocalId, &plan::ProductPlan, &str)> {
    plan.products
        .iter()
        .filter(|entry| entry.product == Product::Breg)
        .flat_map(|entry| {
            plan.people.iter().filter_map(move |(alias, person)| {
                let role = person.grant_for(entry)?.breg_role.as_ref()?;
                Some((role.mandate_register.as_ref()?, entry, alias.as_str()))
            })
        })
}

fn mandate_key(register: &LocalId) -> String {
    format!("documents-mandate-{register}-key")
}

#[derive(Default)]
pub(super) struct RuntimeBindings {
    server: Option<TokenServer>,
    input: Option<Arc<RunInput>>,
    origins: BTreeMap<String, String>,
    evidence_key: Option<Zeroizing<Vec<u8>>>,
    clients_report: serde_json::Map<String, Value>,
    marked_expiry: Option<Arc<AtomicU64>>,
    preview_services: PreviewServiceKeys,
    // Kept outside the server state so Issuer's Tokio runtime is dropped on
    // the supervisor thread, never from inside the token server's runtime.
    _issuer: Option<Arc<Issuer>>,
}

impl RuntimeBindings {
    pub(super) fn prepare(
        root: &Path,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        origins: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let bindings = &input.plan.bindings;
        let mut clients = Vec::new();
        let preview_services = prepare_preview_service_clients(&input, &mut clients)?;
        for (register, entry, alias) in mandate_bindings(&input.plan) {
            let (client, key) = machine_client(&input, alias, entry)?;
            write_private(&root.join(mandate_key(register)), &key)?;
            clients.push(client);
        }
        if bindings.breg_review_authority.is_none()
            && bindings.casework_context_provider.is_none()
            && bindings.coordinator_review_producer.is_none()
            && bindings.coordinator_breg_client.is_none()
            && bindings.evidence_source.is_none()
            && !input.plan.has_marked_clients()
            && clients.is_empty()
        {
            return Ok(Self::default());
        }
        bindings.validate(&input.plan)?;
        ensure!(
            bindings.coordinator_breg_client.is_none()
                || (origins.contains_key(Product::Coordinator.name())
                    && origins.contains_key(Product::Breg.name())),
            "the Coordinator BReg client binding requires reserved Coordinator and BReg origins"
        );
        ensure!(
            (bindings.breg_review_authority.is_none()
                && bindings.casework_context_provider.is_none())
                || (origins.contains_key(Product::Breg.name())
                    && origins.contains_key(Product::Casework.name())),
            "run-local bindings require reserved BReg and Casework origins"
        );
        ensure!(
            bindings.coordinator_review_producer.is_none()
                || (origins.contains_key(Product::Coordinator.name())
                    && origins.contains_key(Product::Casework.name())),
            "the Coordinator review producer binding requires reserved Coordinator and Casework origins"
        );

        if let Some(binding) = &bindings.breg_review_authority {
            prepare_binding(
                root,
                &input,
                &binding.identity,
                Product::Casework,
                BREG_REVIEW_CLIENT,
                &mut clients,
            )?;
        }
        if let Some(binding) = &bindings.casework_context_provider {
            prepare_binding(
                root,
                &input,
                &binding.identity,
                Product::Breg,
                CASEWORK_CONTEXT_CLIENT,
                &mut clients,
            )?;
        }
        if let Some(binding) = &bindings.coordinator_review_producer {
            prepare_binding(
                root,
                &input,
                &binding.identity,
                Product::Casework,
                COORDINATOR_REVIEW_CLIENT,
                &mut clients,
            )?;
            // Casework signs each completion with this key and the
            // Coordinator verifies it: exact random bytes, owner-only, per run.
            let mut key = Zeroizing::new([0_u8; 32]);
            getrandom::fill(key.as_mut())
                .map_err(|_| anyhow::anyhow!("cannot generate the review completion key"))?;
            write_private(&root.join(COORDINATOR_COMPLETION_KEY), key.as_ref())?;
        }
        if let Some(binding) = &bindings.coordinator_breg_client {
            prepare_binding(
                root,
                &input,
                &binding.identity,
                Product::Breg,
                COORDINATOR_BREG_CLIENT_FILE,
                &mut clients,
            )?;
        }
        let evidence_key = if let Some(binding) = &bindings.evidence_source {
            let (client, key) =
                machine_client(&input, &binding.identity, input.plan.product(Product::Breg))?;
            clients.push(client);
            Some(key)
        } else {
            None
        };
        let mut clients_report = serde_json::Map::new();
        if input.plan.has_marked_clients() {
            let keys = root.join("client-credentials");
            super::private_directory(&keys)?;
            for (alias, person) in input.plan.marked_clients() {
                let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
                let key_file = keys.join(alias);
                write_private(&key_file, &encode_private_jwk(&key)?)?;
                let resources: BTreeMap<String, BTreeSet<String>> = input
                    .plan
                    .products
                    .iter()
                    .filter_map(|entry| {
                        person.grant_for(entry).map(|grant| {
                            (
                                entry.audience.clone(),
                                grant.scopes.iter().cloned().collect(),
                            )
                        })
                    })
                    .collect();
                clients_report.insert(
                    person.client.clone(),
                    json!({
                        "key_file": key_file, "resources": resources.keys().collect::<Vec<_>>(),
                    }),
                );
                clients.push(MachineClient {
                    client_id: person.client.clone(),
                    person: alias.clone(),
                    public_key: key.public(),
                    grant: MachineGrant::Marked(resources),
                });
            }
        }
        let marked_expiry = (!clients_report.is_empty()).then(|| Arc::new(AtomicU64::new(0)));
        let state = marked_expiry
            .as_ref()
            .and_then(|_| input.project_state(root))
            .or_else(|| input.workflow_state(root));
        let listener = super::products::retained_loopback_listener(
            state.as_deref(),
            "client-credentials-port",
            "the run-local token endpoint",
            "for this project's clients and workflows",
        )
        .map_err(super::operational)?;
        let server = start_token_server(
            listener,
            input.clone(),
            issuer.clone(),
            clients,
            marked_expiry.clone(),
        )?;
        Ok(Self {
            server: Some(server),
            input: Some(input),
            origins: origins.clone(),
            evidence_key,
            clients_report,
            marked_expiry,
            preview_services,
            _issuer: Some(issuer),
        })
    }

    pub(super) fn preview_service_credential(
        &self,
        role: &str,
        product: &str,
        run_expires: u64,
    ) -> Result<PrivateKeyJwtConfig> {
        let credential = self
            .preview_services
            .get(role)
            .and_then(|products| products.get(product))
            .context("missing scoped preview service credential")?;
        let input = self.input.as_ref().context("missing development plan")?;
        let server = self.server.as_ref().context("missing run token endpoint")?;
        let entry = input
            .plan
            .entry(&credential.project)
            .context("missing preview service project")?;
        let identity = &input.plan.function_identities[role];
        let grant = identity
            .grant_for(entry)
            .context("missing preview service grant")?;
        ensure!(run_expires > clock()?, "the development run has expired");
        credential.expiry.store(run_expires, Ordering::Release);
        Ok(PrivateKeyJwtConfig::new(
            server.endpoint.parse()?,
            &identity.client,
            credential.key.clone(),
        )
        .with_audience(&input.plan.issuer)
        .with_resource(&entry.audience)
        .with_scopes(grant.scopes.iter().cloned()))
    }

    pub(super) fn report_client_credentials(&self, report: &mut Value, expires: u64) {
        if let (Some(expiry), Some(server), Some(input)) =
            (&self.marked_expiry, &self.server, &self.input)
        {
            expiry.store(expires, Ordering::Release);
            report["issuer"] = json!(input.plan.issuer);
            report["token_endpoint"] = json!(server.endpoint);
            report["clients"] = json!(self.clients_report);
        }
    }

    pub(super) fn configure_evidence(&mut self, target: &Path, secrets: &Path) -> Result<()> {
        let Some(input) = self.input.as_ref() else {
            return Ok(());
        };
        let Some(binding) = &input.plan.bindings.evidence_source else {
            return Ok(());
        };
        let person = &input.plan.people[&binding.identity];
        let filename = format!("evidence-source-{}", input.run_id);
        let mut config = super::products::evidence::read_yaml(target)?;
        render_evidence(
            binding,
            &mut config,
            &input.plan.issuer,
            &self.origins[Product::Breg.name()],
            &self
                .server
                .as_ref()
                .context("missing run token endpoint")?
                .endpoint,
            &input.plan.product(Product::Breg).audience,
            &person.grants[&Product::Breg].scopes.join(" "),
            &filename,
        )?;
        super::ensure_private(
            secrets.parent().context("missing generated directory")?,
            true,
        )?;
        super::ensure_private(secrets, true)?;
        let key = self
            .evidence_key
            .take()
            .context("missing Evidence source key")?;
        write_private(&secrets.join(format!("{filename}-key")), &key)?;
        write_private(
            &secrets.join(format!("{filename}-id")),
            person.client.as_bytes(),
        )?;
        write_private(target, &super::generated_yaml(&config)?)
    }

    pub(super) fn configure(&self, product: Product, config: &mut Value) {
        let Some(input) = self.input.as_ref() else {
            return;
        };
        let endpoint = &self
            .server
            .as_ref()
            .expect("prepared token server")
            .endpoint;
        render(
            &input.plan,
            &input.plan.issuer,
            product,
            &self.origins,
            endpoint,
            config,
        );
    }
}

/// Human reads go through the run's review listener. The direct BReg
/// endpoint and its service credential remain in use for status reads.
pub(super) fn render_preview_review(plan: &Plan, origin: &str, profile: &str, config: &mut Value) {
    let binding = plan
        .bindings
        .casework_context_provider
        .as_ref()
        .expect("preview review door requires a context provider");
    let provider = config["contextProviders"][binding.deployment_ref()]
        .as_object_mut()
        .expect("rendered Casework context provider");
    provider.remove("humanSourceAuthentication");
    provider.insert(
        "humanSourceReads".into(),
        json!({
            "mode": "session",
            "readUrl": format!("{origin}/source/"),
            "accessProfile": profile,
        }),
    );
}

/// Writes the binding the plan configures for `product` into its runtime
/// configuration. The issuer is resolved for the current phase: a static
/// preflight URL during check, or the captured issuer during the run.
fn render(
    plan: &Plan,
    issuer: &str,
    product: Product,
    origins: &BTreeMap<String, String>,
    token_endpoint: &str,
    config: &mut Value,
) {
    match product {
        Product::Documents => {
            for (register, entry, alias) in mandate_bindings(plan) {
                let person = &plan.people[alias];
                let grant = person.grant_for(entry).expect("selected mandate grant");
                let [scope] = grant.scopes.as_slice() else {
                    unreachable!("a selected mandate grant has exactly one scope");
                };
                config["mandateChecks"][register.as_str()] = json!({
                    "audience": entry.audience,
                    "baseUrl": origins[entry.key()],
                    "tokenEndpoint": token_endpoint,
                    "clientAssertionAudience": issuer,
                    "clientId": person.client,
                    "privateKeyRef": format!("secret:file/{}", mandate_key(register)),
                    "scope": scope,
                });
            }
        }
        Product::Breg => {
            let Some(binding) = plan.bindings.breg_review_authority.as_ref() else {
                return;
            };
            let grant = &plan.people[&binding.identity].grants[&Product::Casework];
            let (client_id_ref, client_assertion_key_ref) = client_refs(BREG_REVIEW_CLIENT);
            config["reviewAuthorities"][binding.id.as_str()] = json!({
                "endpoint": origins[Product::Casework.name()],
                "profile": grant.profile,
                "privateKeyJwt": {
                    "tokenEndpoint": token_endpoint,
                    "clientIdRef": client_id_ref,
                    "clientAssertionKeyRef": client_assertion_key_ref,
                    "assertionAudience": issuer,
                    "resource": plan.product(Product::Casework).audience,
                    "scopes": grant.scopes,
                },
                "producerId": binding.producer,
                "recoveryDays": 7,
            });
        }
        Product::Casework => {
            if let Some(binding) = plan.bindings.coordinator_review_producer.as_ref() {
                config["destinations"]["hooks"][binding.completion_destination.as_str()] = json!({
                    "url": format!("{}{REVIEW_COMPLETIONS_PATH}", origins[Product::Coordinator.name()]),
                    "hmacSha256KeyRef": format!("secret:file/{COORDINATOR_COMPLETION_KEY}"),
                });
            }
            let Some(binding) = plan.bindings.casework_context_provider.as_ref() else {
                return;
            };
            let grant = &plan.people[&binding.identity].grants[&Product::Breg];
            let (client_id_ref, client_assertion_key_ref) = client_refs(CASEWORK_CONTEXT_CLIENT);
            config["contextProviders"][binding.deployment_ref()] = json!({
                "humanSourceAuthentication": {
                    "audience": plan.product(Product::Breg).audience,
                },
                "baseUrl": origins[Product::Breg.name()],
                "statusProfile": grant.profile,
                "tokenEndpoint": token_endpoint,
                "clientAssertionAudience": issuer,
                "resource": plan.product(Product::Breg).audience,
                "scopes": grant.scopes,
                "clientIdRef": client_id_ref,
                "clientAssertionKeyRef": client_assertion_key_ref,
            });
        }
        Product::Coordinator => {
            if let Some(binding) = plan.bindings.coordinator_breg_client.as_ref() {
                if let Some(connection) = config["connections"]
                    .get_mut(binding.connection.as_str())
                    .and_then(Value::as_object_mut)
                {
                    // The grant alone supplies the profile and scopes, and the
                    // authorization is replaced whole, so no authored member
                    // such as task authority survives.
                    let person = &plan.people[&binding.identity];
                    let grant = &person.grants[&Product::Breg];
                    let (_, signing_key_ref) = client_refs(COORDINATOR_BREG_CLIENT_FILE);
                    connection.insert("baseUrl".into(), json!(origins[Product::Breg.name()]));
                    connection.insert("profile".into(), json!(grant.profile));
                    connection.insert(
                        "authorization".into(),
                        json!({
                            "tokenEndpoint": token_endpoint,
                            "clientAssertionAudience": issuer,
                            "clientId": person.client,
                            "signingKeyRef": signing_key_ref,
                            "resource": plan.product(Product::Breg).audience,
                            "scopes": grant.scopes,
                        }),
                    );
                }
            }
            let Some(binding) = plan.bindings.coordinator_review_producer.as_ref() else {
                return;
            };
            let Some(connection) = config["connections"]
                .get_mut(binding.connection.as_str())
                .and_then(Value::as_object_mut)
            else {
                return;
            };
            let person = &plan.people[&binding.identity];
            let grant = &person.grants[&Product::Casework];
            let (_, signing_key_ref) = client_refs(COORDINATOR_REVIEW_CLIENT);
            connection.insert("baseUrl".into(), json!(origins[Product::Casework.name()]));
            connection.insert("profile".into(), json!(grant.profile));
            connection.insert(
                "authorization".into(),
                json!({
                    "tokenEndpoint": token_endpoint,
                    "clientAssertionAudience": issuer,
                    "clientId": person.client,
                    "signingKeyRef": signing_key_ref,
                    "resource": plan.product(Product::Casework).audience,
                    "scopes": grant.scopes,
                }),
            );
            if let Some(completion) = connection
                .get_mut("completion")
                .and_then(Value::as_object_mut)
            {
                completion.remove("previousHmacSha256KeyRef");
                completion.insert(
                    "hmacSha256KeyRef".into(),
                    json!(format!("secret:file/{COORDINATOR_COMPLETION_KEY}")),
                );
            }
        }
        // Evidence has no bindings: a caller reaches it with a test token.
        // Messaging has no bindings: a caller reaches it with a test token.
        _ => {}
    }
}

/// The Coordinator's signed event route, as its HTTP contract declares it.
/// rstack dev depends on no product crate.
const EVENT_TRIGGER_PATH: &str = "/v1/events";

/// The run's BReg hook destinations, each bound to the Coordinator event
/// trigger it matches or left on the capture sink.
///
/// A destination matches a trigger when every event the destination sends
/// has exactly the trigger's `eventType` and `dataSchema`. A Record hook sends
/// its `id` as the type with its own data schema. A Proposal hook sends
/// `proposal.<transition>` for each transition it declares, with the one
/// Proposal event schema. Two Proposal hooks on the same transition therefore
/// send the same event: when several destinations match one trigger, only the
/// destination whose ID equals the trigger's ID is bound, and with none the
/// start is refused. A destination that matches two triggers is refused too,
/// since one destination signs with one trigger's key. Both refusals happen
/// before any product runtime starts. A destination that matches no trigger
/// keeps the capture sink. A trigger no destination matches is reported
/// unbound: Coordinator needs a key for every trigger, so it gets a fresh key
/// no sender holds, under a source no producer stamps when no bound trigger
/// shares its alias. An unbound trigger is also reported with each near miss:
/// a destination that sends the trigger's event among others, or sends its
/// `eventType` under another `dataSchema`. A near miss starts nothing, and the
/// report names the fix. A destination the plan's external hooks name keeps
/// that receiver.
///
/// Each bound destination keeps the key file the run writes for it, and the
/// trigger's `eventSources` entry names the same file, so every binding has
/// its own key.
pub(super) struct BregEventTriggers {
    workflow: String,
    /// The `source` the bound triggers name in the workflow.
    source: Option<String>,
    /// The event source URI the run's BReg stamps on every delivery.
    breg_source: String,
    /// The BReg resource name that prefixes each destination's key file.
    breg_name: String,
    coordinator_origin: String,
    /// The trigger each bound destination feeds, by destination.
    bound: BTreeMap<String, String>,
    /// Destinations that keep the capture sink.
    captured: BTreeSet<String>,
    /// Triggers no destination feeds, with the `source` alias each names.
    unbound: BTreeMap<String, Option<String>>,
    /// The destinations that nearly feed each unbound trigger, with the
    /// reason and its fix.
    near_misses: BTreeMap<String, Vec<(String, String)>>,
}

/// One BReg hook a destination receives, as the events inventory lists it.
struct SentHook<'a> {
    hook: &'a str,
    /// The event types the hook sends, one per Proposal transition.
    types: Vec<String>,
    schema: &'a str,
}

/// Each destination that nearly feeds a trigger of `event` and `schema`,
/// with the reason and its fix. A destination matches only when it sends that
/// one event, so one that sends it among others is a near miss, and so is one
/// that sends the event type under another data schema.
fn near_misses(
    sends: &BTreeMap<&str, Option<BTreeSet<(String, &str)>>>,
    hooks: &BTreeMap<&str, Vec<SentHook>>,
    event: &str,
    schema: &str,
) -> Vec<(String, String)> {
    let mut misses = Vec::new();
    for (destination, events) in sends {
        let (Some(events), Some(sent)) = (events, hooks.get(destination)) else {
            continue;
        };
        let sends_event = |hook: &&SentHook| hook.types.iter().any(|sent| sent == event);
        let reason = if let Some(hook) = sent
            .iter()
            .filter(sends_event)
            .find(|hook| hook.schema == schema)
        {
            if hook.types.len() > 1 {
                let mut types = hook.types.clone();
                types.sort();
                format!(
                    "BReg hook {} on destination {destination} sends {}. Declare only the {} transition on it, or give a hook with that transition alone its own destination.",
                    hook.hook,
                    types.join(", "),
                    event.strip_prefix("proposal.").unwrap_or(event)
                )
            } else {
                let others: Vec<String> = events
                    .iter()
                    .filter(|(sent, sent_schema)| (sent.as_str(), *sent_schema) != (event, schema))
                    .map(|(sent, sent_schema)| {
                        if sent == event {
                            format!("{sent} with data schema {sent_schema}")
                        } else {
                            sent.clone()
                        }
                    })
                    .collect();
                format!(
                    "BReg hook destination {destination} also sends {}. Give hook {} its own destination.",
                    others.join(", "),
                    hook.hook
                )
            }
        } else if let Some(hook) = sent.iter().find(sends_event) {
            format!(
                "The trigger expects data schema {schema}, and hook {} on destination {destination} sends {}. Set the trigger's dataSchema to the one the hook sends.",
                hook.hook, hook.schema
            )
        } else {
            continue;
        };
        misses.push(((*destination).to_owned(), reason));
    }
    misses
}

/// The run file of a BReg hook destination's delivery key, which the bound
/// Coordinator trigger verifies with.
pub(super) fn hook_key_file(breg_name: &str, destination: &str) -> String {
    format!("{breg_name}-hook-{destination}")
}

/// The run file of the key for a Coordinator trigger nothing in the run feeds.
fn unbound_key_file(trigger: &str) -> String {
    format!("coordinator-trigger-{trigger}")
}

/// The text of the authored Coordinator `runtime.yaml` that `coordinatorctl
/// check` reads when the run's BReg feeds the `workflow`'s event triggers, or
/// None when `runtime` already names a key for every trigger.
///
/// The check refuses a trigger without an `eventSources` key entry, and the
/// run writes those entries itself, so the author writes none. The text adds
/// an entry for each trigger that lacks one, under the trigger's `source`
/// alias, with a source URI no producer stamps and a key reference named like
/// the run's, from a secret provider the file enables. Authored entries win.
/// With no authored `eventSources` the entries follow the authored text, so
/// every authored line keeps its number. A file whose YAML style allows no
/// appended block is written out again whole.
pub(super) fn check_runtime_text(
    text: &str,
    runtime: &Value,
    workflow: &Value,
) -> Result<Option<String>> {
    let workflow_id = workflow
        .pointer("/project/id")
        .and_then(Value::as_str)
        .context("coordinator workflow does not name an id")?;
    let authored = runtime.get("eventSources");
    let environment_only = runtime.pointer("/secretProviders/file").is_none()
        && runtime.pointer("/secretProviders/environment").is_some();
    let mut added = serde_json::Map::new();
    let triggers = workflow
        .pointer("/workflow/eventTriggers")
        .and_then(Value::as_object);
    for (name, trigger) in triggers.into_iter().flatten() {
        // Coordinator refuses a trigger without a source on its own.
        let Some(alias) = trigger["source"].as_str() else {
            continue;
        };
        if authored
            .and_then(|sources| {
                sources
                    .get(alias)?
                    .get("triggers")?
                    .get(workflow_id)?
                    .get(name)
            })
            .is_some()
        {
            continue;
        }
        let key = if environment_only {
            let name: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("secret:env/COORDINATOR_TRIGGER_{name}")
        } else {
            format!("secret:file/{}", unbound_key_file(name))
        };
        let entry = added.entry(alias.to_owned()).or_insert_with(|| {
            json!({
                "source": format!("urn:registrystack:rstack-dev:check:{alias}"),
                "triggers": {workflow_id: {}},
            })
        });
        entry["triggers"][workflow_id][name.as_str()] = json!({"hmacSha256KeyRef": key});
    }
    if added.is_empty() {
        return Ok(None);
    }
    let mut sources = match authored {
        None => {
            let mut staged = text.to_owned();
            if !staged.is_empty() && !staged.ends_with('\n') {
                staged.push('\n');
            }
            staged.push_str(&serde_norway::to_string(&json!({"eventSources": added}))?);
            let mut merged = runtime.clone();
            merged["eventSources"] = Value::Object(added);
            let reads_back = registry_platform_yaml::Reader::new("runtime.yaml")
                .scan(staged.as_bytes())
                .ok()
                .flatten()
                .is_some_and(|read| read.to_json_value() == merged);
            return Ok(Some(if reads_back {
                staged
            } else {
                serde_norway::to_string(&merged)?
            }));
        }
        Some(Value::Object(sources)) => sources.clone(),
        Some(Value::Null) => serde_json::Map::new(),
        // The check reports an authored entry of the wrong shape itself.
        Some(_) => return Ok(None),
    };
    for (alias, entry) in added {
        let Some(existing) = sources.get_mut(&alias) else {
            sources.insert(alias, entry);
            continue;
        };
        let keys = existing
            .as_object_mut()
            .map(|existing| existing.entry("triggers").or_insert_with(|| json!({})))
            .and_then(Value::as_object_mut)
            .map(|triggers| triggers.entry(workflow_id).or_insert_with(|| json!({})))
            .and_then(Value::as_object_mut);
        // The check reports an authored entry of the wrong shape itself.
        let Some(keys) = keys else {
            continue;
        };
        for (trigger, key) in entry["triggers"][workflow_id]
            .as_object()
            .into_iter()
            .flatten()
        {
            keys.insert(trigger.clone(), key.clone());
        }
    }
    let mut merged = runtime.clone();
    merged["eventSources"] = Value::Object(sources);
    Ok(Some(serde_norway::to_string(&merged)?))
}

impl BregEventTriggers {
    /// Matches the destinations in `deliveries`, the `bregctl explain events`
    /// inventory, to the event triggers of the authored Coordinator
    /// `workflow`. Destinations in `external` are left to the plan.
    pub(super) fn plan(
        deliveries: &[Value],
        workflow: &Value,
        external: &BTreeSet<String>,
        coordinator_origin: &str,
        breg_source: &str,
        breg_name: &str,
    ) -> Result<Self> {
        let workflow_id = workflow
            .pointer("/project/id")
            .and_then(Value::as_str)
            .context("coordinator workflow does not name an id")?;
        LocalId::new(workflow_id).context("invalid Coordinator workflow identifier")?;
        // The events each destination sends, or None when one of them can
        // start no run: a statistical release names no Record or Proposal.
        let mut sends = BTreeMap::<&str, Option<BTreeSet<(String, &str)>>>::new();
        // Each hook a destination receives, with the events it sends, for
        // explaining near misses.
        let mut hooks = BTreeMap::<&str, Vec<SentHook>>::new();
        for delivery in deliveries {
            let Some(destination) = delivery["destinationId"].as_str() else {
                continue;
            };
            if external.contains(destination) {
                continue;
            }
            let types = match delivery["owner"]["type"].as_str() {
                Some("record-type") => delivery["eventId"]
                    .as_str()
                    .map(|event| vec![event.to_owned()]),
                Some("proposal-action") => delivery["transitions"].as_array().map(|transitions| {
                    transitions
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|transition| format!("proposal.{transition}"))
                        .collect()
                }),
                _ => None,
            };
            let events = sends
                .entry(destination)
                .or_insert_with(|| Some(BTreeSet::new()));
            match (types, delivery["dataSchema"].as_str(), events.as_mut()) {
                (Some(types), Some(schema), Some(events)) => {
                    events.extend(types.iter().map(|event| (event.clone(), schema)));
                    hooks.entry(destination).or_default().push(SentHook {
                        hook: delivery["eventId"].as_str().unwrap_or(destination),
                        types,
                        schema,
                    });
                }
                _ => *events = None,
            }
        }
        let mut claims = BTreeMap::<&str, Vec<&str>>::new();
        let mut sources = BTreeMap::<&str, &str>::new();
        let mut unbound = BTreeMap::new();
        let mut nearly = BTreeMap::new();
        let triggers = workflow
            .pointer("/workflow/eventTriggers")
            .and_then(Value::as_object);
        for (name, trigger) in triggers.into_iter().flatten() {
            LocalId::new(name.as_str()).context("invalid Coordinator event trigger identifier")?;
            let (Some(event), Some(schema)) = (
                trigger["eventType"].as_str(),
                trigger["dataSchema"].as_str(),
            ) else {
                unbound.insert(name.clone(), trigger["source"].as_str().map(str::to_owned));
                continue;
            };
            let wanted = (event.to_owned(), schema);
            let matches: Vec<&str> = sends
                .iter()
                .filter(|(_, events)| {
                    events
                        .as_ref()
                        .is_some_and(|events| events.len() == 1 && events.contains(&wanted))
                })
                .map(|(destination, _)| *destination)
                .collect();
            let destination = match matches.as_slice() {
                [] => {
                    unbound.insert(name.clone(), trigger["source"].as_str().map(str::to_owned));
                    let misses = near_misses(&sends, &hooks, event, schema);
                    if !misses.is_empty() {
                        nearly.insert(name.clone(), misses);
                    }
                    continue;
                }
                [only] => *only,
                several => several
                    .iter()
                    .copied()
                    .find(|destination| destination == name)
                    .with_context(|| {
                        format!(
                            "Coordinator event trigger {workflow_id}/{name} matches the BReg hook destinations {}, which send the same event. Rename the trigger to the destination it should receive.",
                            several.join(", ")
                        )
                    })?,
            };
            claims.entry(destination).or_default().push(name);
            sources.insert(
                name,
                trigger["source"]
                    .as_str()
                    .context("coordinator event trigger does not name a source")?,
            );
        }
        for (destination, triggers) in &claims {
            ensure!(
                triggers.len() == 1,
                "BReg hook destination {destination} matches the Coordinator event triggers {}. A destination feeds one trigger: give each trigger its own BReg hook destination.",
                triggers
                    .iter()
                    .map(|trigger| format!("{workflow_id}/{trigger}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let named: BTreeSet<&str> = sources.values().copied().collect();
        ensure!(
            named.len() <= 1,
            "The Coordinator event triggers {} receive the run's BReg events under different sources ({}). Name one source for them.",
            sources.keys().copied().collect::<Vec<_>>().join(", "),
            named.into_iter().collect::<Vec<_>>().join(", ")
        );
        let bound: BTreeMap<String, String> = claims
            .into_iter()
            .map(|(destination, triggers)| (destination.to_owned(), triggers[0].to_owned()))
            .collect();
        Ok(Self {
            workflow: workflow_id.to_owned(),
            source: named.into_iter().next().map(str::to_owned),
            breg_source: breg_source.to_owned(),
            breg_name: breg_name.to_owned(),
            coordinator_origin: coordinator_origin.to_owned(),
            captured: sends
                .keys()
                .filter(|destination| !bound.contains_key(**destination))
                .map(|destination| (*destination).to_owned())
                .collect(),
            bound,
            unbound,
            near_misses: nearly,
        })
    }

    /// The event URL of the trigger each bound destination feeds.
    pub(super) fn urls(&self) -> BTreeMap<String, String> {
        self.bound
            .keys()
            .filter_map(|destination| Some((destination.clone(), self.url(destination)?)))
            .collect()
    }

    /// The event URL of the trigger the bound `destination` feeds. None when
    /// the run captures the destination.
    fn url(&self, destination: &str) -> Option<String> {
        self.bound.get(destination).map(|trigger| {
            format!(
                "{}{EVENT_TRIGGER_PATH}/{}/{trigger}",
                self.coordinator_origin, self.workflow
            )
        })
    }

    /// Whether any destination feeds a trigger.
    pub(super) fn feeds(&self) -> bool {
        !self.bound.is_empty()
    }

    /// Whether any destination is captured.
    pub(super) fn captures(&self) -> bool {
        !self.captured.is_empty()
    }

    fn key_ref(&self, destination: &str) -> String {
        format!(
            "secret:file/{}",
            hook_key_file(&self.breg_name, destination)
        )
    }

    /// The key files the run writes, each with fresh bytes, for the triggers
    /// nothing feeds.
    pub(super) fn unbound_key_files(&self) -> impl Iterator<Item = String> + '_ {
        self.unbound
            .iter()
            .filter(|(_, source)| source.is_some())
            .map(|(trigger, _)| unbound_key_file(trigger))
    }

    /// Writes the `eventSources` entries: the bound destinations' events
    /// under the run's BReg source, each trigger verifying with its
    /// destination's key, and every unbound trigger with its own key.
    pub(super) fn configure_coordinator(&self, config: &mut Value) {
        let mut sources = serde_json::Map::new();
        if let Some(source) = &self.source {
            let triggers: serde_json::Map<String, Value> = self
                .bound
                .iter()
                .map(|(destination, trigger)| {
                    (
                        trigger.clone(),
                        json!({"hmacSha256KeyRef": self.key_ref(destination)}),
                    )
                })
                .collect();
            sources.insert(
                source.clone(),
                json!({"source": self.breg_source, "triggers": {self.workflow.as_str(): triggers}}),
            );
        }
        for (trigger, source) in &self.unbound {
            // Coordinator refuses a trigger without a source on its own.
            let Some(source) = source else {
                continue;
            };
            let entry = sources.entry(source.clone()).or_insert_with(|| {
                json!({
                    "source": format!("urn:registrystack:rstack-dev:unbound:{source}"),
                    "triggers": {self.workflow.as_str(): {}},
                })
            });
            entry["triggers"][self.workflow.as_str()][trigger.as_str()] = json!({
                "hmacSha256KeyRef": format!("secret:file/{}", unbound_key_file(trigger)),
            });
        }
        for (source, entry) in sources {
            config["eventSources"][source] = entry;
        }
    }

    /// Where each destination's events go, the triggers nothing feeds, and
    /// the destinations that nearly feed them.
    pub(super) fn report(&self, sink: Option<&str>) -> Value {
        let mut destinations = serde_json::Map::new();
        for (destination, trigger) in &self.bound {
            destinations.insert(
                destination.clone(),
                json!({"workflow": self.workflow, "trigger": trigger, "url": self.url(destination)}),
            );
        }
        for destination in &self.captured {
            destinations.insert(
                destination.clone(),
                json!({"captured": sink.map(|origin| format!("{origin}/received"))}),
            );
        }
        json!({
            "destinations": destinations,
            "unboundTriggers": self
                .unbound
                .keys()
                .map(|trigger| format!("{}/{trigger}", self.workflow))
                .collect::<Vec<_>>(),
            "nearMisses": self
                .near_misses
                .iter()
                .map(|(trigger, misses)| {
                    (
                        format!("{}/{trigger}", self.workflow),
                        misses
                            .iter()
                            .map(|(destination, reason)| {
                                json!({"destination": destination, "reason": reason})
                            })
                            .collect::<Value>(),
                    )
                })
                .collect::<serde_json::Map<_, _>>(),
        })
    }
}

/// The secret references of the machine client `filename` names.
fn client_refs(filename: &str) -> (String, String) {
    (
        format!("secret:file/{filename}-id"),
        format!("secret:file/{filename}-key"),
    )
}

/// Origin and token endpoint `check` renders with. Nothing listens there: the
/// product checks refuse a binding's shape, not the address it names.
pub(super) const CHECK_ORIGIN: &str = "http://127.0.0.1:1";
const CHECK_TOKEN_ENDPOINT: &str = "http://127.0.0.1:1/oauth2/token";

/// Resolve only the authored run placeholder for static inspection. This
/// never allocates a listener or creates an issuer or machine identity.
/// Runtime rendering uses the worker's captured, allocated issuer directly.
pub(super) fn issuer_for_check(plan: &Plan) -> &str {
    if plan.issuer == "run" {
        CHECK_ORIGIN
    } else {
        &plan.issuer
    }
}

/// Writes the binding the plan configures for `product` into `config` as
/// `start` writes it, at the origin and token endpoint `check` renders with.
pub(super) fn render_for_check(plan: &Plan, product: Product, config: &mut Value) {
    let origins = plan
        .products
        .iter()
        .map(|entry| (entry.key().to_owned(), CHECK_ORIGIN.to_owned()))
        .collect();
    render(
        plan,
        issuer_for_check(plan),
        product,
        &origins,
        CHECK_TOKEN_ENDPOINT,
        config,
    );
}

pub(super) fn render_evidence_for_check(
    bindings: &Bindings,
    issuer: &str,
    resource: &str,
    scope: &str,
    config: &mut Value,
) -> Result<()> {
    if let Some(binding) = &bindings.evidence_source {
        render_evidence(
            binding,
            config,
            issuer,
            CHECK_ORIGIN,
            CHECK_TOKEN_ENDPOINT,
            resource,
            scope,
            "evidence-source-check",
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_evidence(
    binding: &EvidenceSource,
    config: &mut Value,
    issuer: &str,
    origin: &str,
    token_endpoint: &str,
    resource: &str,
    scope: &str,
    filename: &str,
) -> Result<()> {
    let endpoints = config
        .get_mut("connections")
        .and_then(|connections| connections.get_mut(&binding.connection))
        .and_then(|connection| connection.get_mut("endpoints"))
        .and_then(Value::as_object_mut)
        .filter(|endpoints| !endpoints.is_empty())
        .ok_or_else(|| {
            plan::SemanticRefusal::new(
            EVIDENCE_CONNECTION,
            "The Evidence target has no HTTP endpoints for this connection.",
            "Name a connection with HTTP endpoints in the Evidence project's local-target.yaml.",
        )
        })?;
    let (client_id, key) = client_refs(filename);
    for endpoint in endpoints.values_mut() {
        let auth = endpoint.get_mut("authentication")
            .filter(|authentication| authentication["type"] == "oauth2-private-key-jwt")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| plan::SemanticRefusal::new(
                EVIDENCE_CONNECTION,
                "The Evidence source requires oauth2-private-key-jwt authentication.",
                "Generate the BReg export with --authentication oauth2-private-key-jwt and use that authentication type in local-target.yaml.",
            ))?;
        auth.remove("audience");
        auth.insert("tokenEndpoint".into(), json!(token_endpoint));
        auth.insert("clientIdRef".into(), json!(client_id));
        auth.insert("clientAssertionKeyRef".into(), json!(key));
        auth.insert("clientAssertionAudience".into(), json!(issuer));
        auth.insert("resource".into(), json!(resource));
        auth.insert("scope".into(), json!(scope));
        let endpoint = endpoint
            .as_object_mut()
            .expect("endpoint with authentication is a mapping");
        endpoint.insert("origin".into(), json!(origin));
        endpoint.remove("tlsTrustProfile");
        endpoint.remove("mtlsIdentity");
    }
    Ok(())
}

/// The plan field that produced the member at `member`, a JSON pointer
/// relative to the context provider binding the run writes for Casework.
/// Members only the run supplies land on the binding.
pub(super) fn casework_binding_field(
    plan: &Plan,
    binding: &CaseworkContextProvider,
    member: &str,
) -> String {
    match member.split('/').nth(1).unwrap_or_default() {
        "humanSourceAuthentication" => audience_field(plan, Product::Breg),
        "statusProfile" | "scopes" => roles_field(&binding.identity),
        "clientAssertionAudience" => "/issuer".to_owned(),
        "resource" => audience_field(plan, Product::Breg),
        _ => "/bindings/caseworkContextProvider".to_owned(),
    }
}

pub(super) fn roles_field(alias: &str) -> String {
    format!(
        "/people/{}/roles",
        registry_platform_yaml::escape_pointer_segment(alias)
    )
}

fn audience_field(plan: &Plan, product: Product) -> String {
    let index = product_position(plan, product).expect("validated product");
    format!("/products/{index}/audience")
}

fn prepare_binding(
    root: &Path,
    input: &RunInput,
    person_alias: &str,
    product: Product,
    filename: &str,
    clients: &mut Vec<MachineClient>,
) -> Result<()> {
    let (client, key) = machine_client(input, person_alias, input.plan.product(product))?;
    write_private(&root.join(format!("{filename}-key")), &key)?;
    write_private(
        &root.join(format!("{filename}-id")),
        client.client_id.as_bytes(),
    )?;
    clients.push(client);
    Ok(())
}

pub(super) type SessionServiceKeyRefs = BTreeMap<LocalId, BTreeMap<LocalId, SecretReference>>;

pub(super) struct SessionServiceClient {
    role: LocalId,
    project: String,
    client_id: String,
    public_key: PublicJwk,
}

pub(super) fn prepare_session_service_clients<'a>(
    root: &Path,
    input: &RunInput,
    authorities: impl Iterator<Item = &'a FunctionServiceProducts>,
) -> Result<(Vec<SessionServiceClient>, SessionServiceKeyRefs)> {
    let mut clients = Vec::new();
    let mut keys = SessionServiceKeyRefs::new();
    for service in authorities {
        let preview = input.preview.as_ref().context("missing Session preview")?;
        let identity = input
            .plan
            .function_identities
            .get(service.role.as_str())
            .context("missing Session service identity")?;
        let product_keys = keys.entry(service.role.clone()).or_default();
        for product in &service.products {
            let Entry::Vacant(slot) = product_keys.entry(product.clone()) else {
                continue;
            };
            let entry = preview
                .plan
                .product_for_reference(product, &input.plan)
                .context("missing Session service product")?;
            let grant = identity
                .grant_for(entry)
                .context("missing Session service grant")?;
            if !grant.scopes.is_empty() {
                validate_requested_scopes(&grant.scopes)
                    .context("Session service grant scopes cannot be requested")?;
            }
            // The verification key binds the role to the exact project, even
            // when its client ID, audience and scopes also name another grant.
            let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
            let name = format!("session-function-key-{}", uuid::Uuid::new_v4().simple());
            let reference = SecretReference::parse(format!("secret:file/{name}"))?;
            write_private(&root.join(name), &encode_private_jwk(&key)?)?;
            clients.push(SessionServiceClient {
                role: service.role.clone(),
                project: entry.key().to_owned(),
                client_id: identity.client.clone(),
                public_key: key.public(),
            });
            slot.insert(reference);
        }
    }
    Ok((clients, keys))
}

type PreviewServiceKeys = BTreeMap<String, BTreeMap<String, PreviewServiceKey>>;

struct PreviewServiceKey {
    project: String,
    key: PrivateJwk,
    expiry: Arc<AtomicU64>,
}

fn prepare_preview_service_clients(
    input: &RunInput,
    clients: &mut Vec<MachineClient>,
) -> Result<PreviewServiceKeys> {
    let mut keys = PreviewServiceKeys::new();
    let Some(preview) = &input.preview else {
        return Ok(keys);
    };
    for service in preview.plan.local_service_authorities() {
        let role = service.role.as_str();
        let identity = input
            .plan
            .function_identities
            .get(role)
            .context("missing preview service identity")?;
        for product in &service.products {
            let entry = preview
                .plan
                .product_for_reference(product, &input.plan)
                .context("missing preview service product")?;
            let grant = identity
                .grant_for(entry)
                .context("missing preview service grant")?;
            if grant.scopes.is_empty() {
                continue;
            }
            if let Entry::Vacant(slot) = keys
                .entry(role.to_owned())
                .or_default()
                .entry(product.as_str().to_owned())
            {
                // A role keeps its generated client ID. Its verified key
                // selects one project even when BReg shares the audience.
                let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
                let project = entry.key().to_owned();
                let expiry = Arc::new(AtomicU64::new(0));
                clients.push(MachineClient {
                    client_id: identity.client.clone(),
                    person: role.to_owned(),
                    public_key: key.public(),
                    grant: MachineGrant::PreviewService {
                        project: project.clone(),
                        expiry: expiry.clone(),
                    },
                });
                slot.insert(PreviewServiceKey {
                    project,
                    key,
                    expiry,
                });
            }
        }
    }
    Ok(keys)
}

fn machine_client(
    input: &RunInput,
    person_alias: &str,
    entry: &plan::ProductPlan,
) -> Result<(MachineClient, Zeroizing<Vec<u8>>)> {
    let person = &input.plan.people[person_alias];
    let grant = person
        .grant_for(entry)
        .context("missing machine client grant")?;
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
    let client = MachineClient {
        client_id: person.client.clone(),
        person: person_alias.to_owned(),
        public_key: key.public(),
        grant: MachineGrant::Binding {
            project: entry.key().to_owned(),
            resource: entry.audience.clone(),
            scope: grant.scopes.join(" "),
        },
    };
    Ok((client, encode_private_jwk(&key)?))
}

#[derive(Serialize)]
struct PrivateJwkDocument<'a> {
    kty: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alg: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crv: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    d: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dq: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qi: Option<&'a str>,
}

pub(super) fn encode_private_jwk(key: &PrivateJwk) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(&PrivateJwkDocument {
        kty: &key.kty,
        kid: key.kid.as_deref(),
        alg: key.alg.as_deref(),
        crv: key.crv.as_deref(),
        d: key.d.as_deref(),
        x: key.x.as_deref(),
        y: key.y.as_deref(),
        n: key.n.as_deref(),
        e: key.e.as_deref(),
        p: key.p.as_deref(),
        q: key.q.as_deref(),
        dp: key.dp.as_deref(),
        dq: key.dq.as_deref(),
        qi: key.qi.as_deref(),
    })?))
}

struct MachineClient {
    client_id: String,
    person: String,
    public_key: PublicJwk,
    grant: MachineGrant,
}

enum MachineGrant {
    Binding {
        project: String,
        resource: String,
        scope: String,
    },
    Marked(BTreeMap<String, BTreeSet<String>>),
    PreviewService {
        project: String,
        expiry: Arc<AtomicU64>,
    },
}

struct TokenState {
    input: Arc<RunInput>,
    issuer: Weak<Issuer>,
    clients: Vec<MachineClient>,
    audience: String,
    marked_expiry: Option<Arc<AtomicU64>>,
}

fn start_token_server(
    listener: TcpListener,
    input: Arc<RunInput>,
    issuer: Arc<Issuer>,
    clients: Vec<MachineClient>,
    marked_expiry: Option<Arc<AtomicU64>>,
) -> Result<TokenServer> {
    ensure!(!clients.is_empty(), "a run token client is required");
    listener.set_nonblocking(true)?;
    let origin = format!("http://{}", listener.local_addr()?);
    let endpoint = format!("{origin}/oauth2/token");
    let state = Arc::new(TokenState {
        audience: input.plan.issuer.clone(),
        input,
        issuer: Arc::downgrade(&issuer),
        clients,
        marked_expiry,
    });
    let app = Router::new()
        .route("/oauth2/token", post(token))
        .layer(DefaultBodyLimit::max(FORM_LIMIT))
        .with_state(state);
    let server = SpawnedServer::start("rstack-dev-token", listener, app)?;
    Ok(TokenServer {
        endpoint,
        _server: server,
    })
}

pub(super) struct PreviewCoordinatorClient {
    pub(super) client_id: String,
    pub(super) public_key: PublicJwk,
    pub(super) scopes: BTreeSet<String>,
}

struct PreviewTokenState {
    issuer: Weak<Issuer>,
    issuer_id: String,
    audience: String,
    clients: Vec<PreviewCoordinatorClient>,
}

pub(super) fn start_preview_coordinator_issuer(
    listener: TcpListener,
    issuer: &Arc<Issuer>,
    issuer_id: &str,
    audience: String,
    clients: Vec<PreviewCoordinatorClient>,
) -> Result<TokenServer> {
    listener.set_nonblocking(true)?;
    let endpoint = format!("http://{}/oauth2/token", listener.local_addr()?);
    let state = Arc::new(PreviewTokenState {
        issuer: Arc::downgrade(issuer),
        issuer_id: issuer_id.to_owned(),
        audience,
        clients,
    });
    let app = Router::new()
        .route("/oauth2/token", post(preview_coordinator_token))
        .layer(DefaultBodyLimit::max(FORM_LIMIT))
        .with_state(state);
    let server = SpawnedServer::start("rstack-dev-preview-issuer", listener, app)?;
    Ok(TokenServer {
        endpoint,
        _server: server,
    })
}

async fn preview_coordinator_token(
    State(state): State<Arc<PreviewTokenState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let unavailable = || oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    if !valid_form_request(&headers, &body) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(form) = parse_form(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !has_exact_form_keys(&form, CLIENT_CREDENTIALS_FORM_KEYS)
        || form["grant_type"] != "client_credentials"
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(now) = clock() else {
        return unavailable();
    };
    if form["client_assertion_type"] != ASSERTION_TYPE {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let Some(client) =
        verify_client_assertion(&form["client_assertion"], &state.issuer_id, now, |kid| {
            state
                .clients
                .iter()
                .find(|client| {
                    client.client_id == form["client_id"]
                        && client.public_key.kid.as_deref() == Some(kid)
                })
                .map(|client| (client, client.client_id.as_str(), &client.public_key))
        })
    else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    if form["resource"] != state.audience {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
    }
    let Some(scopes) = parse_requested_scopes(&form["scope"], &client.scopes) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
    };
    let Some(issuer) = state.issuer.upgrade() else {
        return unavailable();
    };
    let Ok(access_token) = issuer
        .sign_functions_access(
            &state.issuer_id,
            &state.audience,
            &client.client_id,
            &scopes.into_iter().collect(),
            now + 300,
        )
        .await
    else {
        return unavailable();
    };
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({"access_token": &*access_token, "token_type": "Bearer", "expires_in": 300})),
    )
        .into_response()
}

async fn token(State(state): State<Arc<TokenState>>, headers: HeaderMap, body: Bytes) -> Response {
    match tokio::time::timeout(Duration::from_secs(5), issue_token(state, headers, body)).await {
        Ok(response) => response,
        Err(_) => oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

fn valid_form_request(headers: &HeaderMap, body: &Bytes) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim() == "application/x-www-form-urlencoded")
        })
        && body.len() <= FORM_LIMIT
        && body.is_ascii()
}

fn verify_client_assertion<'a, C, F>(
    assertion: &str,
    expected_audience: &str,
    now: u64,
    find_client: F,
) -> Option<C>
where
    F: FnOnce(&str) -> Option<(C, &'a str, &'a PublicJwk)>,
{
    if assertion.len() > ASSERTION_LIMIT {
        return None;
    }
    let limits = JwsLimits {
        max_compact_bytes: ASSERTION_LIMIT,
        max_header_bytes: 1024,
        max_payload_bytes: 2048,
    };
    let parsed = parse_compact_jws(assertion, &limits).ok()?;
    let kid = parsed.header().get("kid").and_then(Value::as_str)?;
    let (client, client_id, public_key) = find_client(kid)?;
    if public_key.kid.as_deref() != Some(kid)
        || parsed.header().len() != 3
        || !matches!(
            parsed.header().get("typ").and_then(Value::as_str),
            Some(CLIENT_ASSERTION_TYP | "JWT")
        )
        || parsed.header().get("alg").and_then(Value::as_str) != Some("ES256")
    {
        return None;
    }
    let payload = parsed.verify(public_key, &[SigningAlgorithm::Es256]).ok()?;
    let payload = parse_json_strict(payload).ok()?;
    let claims = serde_json::from_value::<AssertionClaims>(payload).ok()?;
    // RFC 10070 section 4 requires the issuer identifier as the only audience
    // and refusal of the token endpoint, so any other value, this endpoint's
    // own URL included, is refused here. This dev endpoint accepts the issuer
    // as one string only: the audience deserializes only as a string, so an
    // array is refused above. That is a local choice, not an RFC requirement,
    // and the endpoint does not promise compatibility with independent
    // clients that send the issuer in an array.
    if claims.iss != client_id
        || claims.sub != client_id
        || claims.aud != expected_audience
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || claims
            .jti
            .chars()
            .any(|value| value.is_control() || value.is_whitespace())
        || claims.iat > now.saturating_add(CLOCK_LEEWAY_SECONDS)
        || claims.exp <= now
        || !(1..=ASSERTION_LIFETIME_SECONDS).contains(&claims.exp.saturating_sub(claims.iat))
    {
        return None;
    }
    Some(client)
}

const CLIENT_CREDENTIALS_FORM_KEYS: &[&str] = &[
    "grant_type",
    "client_id",
    "client_assertion_type",
    "client_assertion",
    "resource",
    "scope",
];

fn has_exact_form_keys(form: &BTreeMap<String, String>, allowed: &[&str]) -> bool {
    form.len() == allowed.len() && form.keys().all(|key| allowed.contains(&key.as_str()))
}

fn client_credentials_form(form: &BTreeMap<String, String>) -> bool {
    CLIENT_CREDENTIALS_FORM_KEYS
        .iter()
        .all(|key| *key == "scope" || form.contains_key(*key))
        && form
            .keys()
            .all(|key| CLIENT_CREDENTIALS_FORM_KEYS.contains(&key.as_str()))
}

pub(super) async fn issue_session_service_token(
    input: &RunInput,
    issuer: &Weak<Issuer>,
    clients: &[SessionServiceClient],
    form: &BTreeMap<String, String>,
    run_expires: &AtomicU64,
) -> Response {
    if !client_credentials_form(form) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if form["client_assertion_type"] != ASSERTION_TYPE {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(client) =
        verify_client_assertion(&form["client_assertion"], &input.plan.issuer, now, |kid| {
            clients
                .iter()
                .find(|candidate| {
                    candidate.client_id == form["client_id"]
                        && candidate.public_key.kid.as_deref() == Some(kid)
                })
                .map(|candidate| {
                    (
                        candidate,
                        candidate.client_id.as_str(),
                        &candidate.public_key,
                    )
                })
        })
    else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    let expires = super::issuer::token_expiry(run_expires.load(Ordering::Acquire), now);
    if expires <= now {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let Some(entry) = input
        .plan
        .entry(&client.project)
        .filter(|entry| entry.audience == form["resource"])
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
    };
    let Some((person, grant)) = input
        .plan
        .function_identities
        .get(client.role.as_str())
        .and_then(|person| person.grant_for(entry).map(|grant| (person, grant)))
    else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let mut expected: Vec<_> = grant.scopes.iter().map(String::as_str).collect();
    expected.sort_unstable();
    let mut requested: Vec<_> = form
        .get("scope")
        .into_iter()
        .flat_map(|scope| scope.split(' '))
        .collect();
    requested.sort_unstable();
    if requested != expected {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
    }
    let Some(issuer) = issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let signed = issuer
        .sign_client_access(
            input,
            person,
            entry,
            &grant.scopes,
            expires,
            super::issuer::TOKEN_LIFETIME_SECONDS,
        )
        .await;
    client_access_response(signed, expires, now)
}

async fn issue_token(state: Arc<TokenState>, headers: HeaderMap, body: Bytes) -> Response {
    if !valid_form_request(&headers, &body) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(form) = parse_form(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !client_credentials_form(&form)
        || (!form.contains_key("scope")
            && !state.clients.iter().any(|client| {
                client.client_id == form["client_id"]
                    && matches!(
                        client.grant,
                        MachineGrant::Marked(_) | MachineGrant::PreviewService { .. }
                    )
            }))
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if form["grant_type"] != "client_credentials" {
        return oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type");
    }
    if form["client_assertion_type"] != ASSERTION_TYPE {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let resource = &form["resource"];
    let scope = form.get("scope");
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(client) =
        verify_client_assertion(&form["client_assertion"], &state.audience, now, |kid| {
            state
                .clients
                .iter()
                .find(|candidate| {
                    candidate.client_id == form["client_id"]
                        && candidate.public_key.kid.as_deref() == Some(kid)
                        && match &candidate.grant {
                            MachineGrant::Binding {
                                resource: expected,
                                scope: exact,
                                ..
                            } => expected == resource && scope == Some(exact),
                            MachineGrant::Marked(_) | MachineGrant::PreviewService { .. } => true,
                        }
                })
                .map(|candidate| {
                    (
                        candidate,
                        candidate.client_id.as_str(),
                        &candidate.public_key,
                    )
                })
        })
    else {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    let identities = if matches!(client.grant, MachineGrant::PreviewService { .. }) {
        &state.input.plan.function_identities
    } else {
        &state.input.plan.people
    };
    let Some(person) = identities.get(&client.person) else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(issuer) = state.issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let max_expires = now.saturating_add(TOKEN_LIFETIME_SECONDS);
    let (signed, expires) = match &client.grant {
        MachineGrant::Binding { project, .. } => {
            let entry = state.input.plan.entry(project).expect("bound project");
            let grant = person.grant_for(entry).expect("bound machine grant");
            (
                issuer
                    .sign_client_access(
                        &state.input,
                        person,
                        entry,
                        &grant.scopes,
                        max_expires,
                        super::issuer::TOKEN_LIFETIME_SECONDS,
                    )
                    .await,
                max_expires,
            )
        }
        MachineGrant::Marked(resources) => {
            let Some(granted) = resources.get(resource) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
            };
            let scopes = match scope {
                None => granted.iter().cloned().collect(),
                Some(scope) => match parse_requested_scopes(scope, granted) {
                    Some(scopes) => scopes,
                    None => return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope"),
                },
            };
            let expiry = state
                .marked_expiry
                .as_ref()
                .expect("marked credential expiry")
                .load(Ordering::Acquire);
            let expires = max_expires.min(expiry);
            if expires <= now {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let entry = state
                .input
                .plan
                .products
                .iter()
                .find(|entry| &entry.audience == resource)
                .expect("marked resource names a plan product");
            (
                issuer
                    .sign_client_access(
                        &state.input,
                        person,
                        entry,
                        &scopes,
                        expires,
                        TOKEN_LIFETIME_SECONDS,
                    )
                    .await,
                expires,
            )
        }
        MachineGrant::PreviewService { project, expiry } => {
            let Some(entry) = state
                .input
                .plan
                .entry(project)
                .filter(|entry| &entry.audience == resource)
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
            };
            let Some(grant) = person.grant_for(entry) else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            };
            let granted: BTreeSet<_> = grant.scopes.iter().cloned().collect();
            let Some(scopes) = scope
                .and_then(|scope| parse_requested_scopes(scope, &granted))
                .filter(|scopes| scopes.len() == granted.len())
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
            };
            let expires = super::issuer::token_expiry(expiry.load(Ordering::Acquire), now);
            if expires <= now {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            (
                issuer
                    .sign_client_access(
                        &state.input,
                        person,
                        entry,
                        &scopes,
                        expires,
                        super::issuer::TOKEN_LIFETIME_SECONDS,
                    )
                    .await,
                expires,
            )
        }
    };
    client_access_response(signed, expires, now)
}

fn client_access_response(signed: Result<Zeroizing<String>>, expires: u64, now: u64) -> Response {
    let Ok(access_token) = signed else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": &*access_token,
            "token_type": "Bearer",
            "expires_in": expires.saturating_sub(now),
        })),
    )
        .into_response()
}

fn parse_form(body: &[u8]) -> Option<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(body) {
        if values
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return None;
        }
    }
    Some(values)
}

fn oauth_error(status: StatusCode, error: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": error})),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
}

fn safe_client_filename(client: &str) -> bool {
    (1..=128).contains(&client.len())
        && client != "."
        && client != ".."
        && !client.contains('/')
        && !client.contains('\\')
        && !client.contains('\0')
        && !client.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn validate_issuer_clients(plan: &Plan) -> Result<()> {
    ensure!(
        !plan.people.is_empty(),
        "rstack dev issuer requires at least one person in dev.yaml"
    );
    let mut seen: BTreeMap<(&str, Product), &str> = BTreeMap::new();
    for (alias, person) in &plan.people {
        ensure!(
            safe_client_filename(&person.client),
            "dev.yaml client {:?} for person {:?} cannot be used as a development issuer client key filename",
            person.client,
            alias
        );
        for &product in person.grants.keys() {
            if let Some(first) = seen.insert((&person.client, product), alias) {
                anyhow::bail!(
                    "dev.yaml client {:?} has grants for {} under both {:?} and {:?}; use distinct clients per product grant for rstack dev issuer",
                    person.client,
                    product.name(),
                    first,
                    alias
                );
            }
        }
    }
    Ok(())
}

struct DevIssuerGrant {
    person: String,
    product: Product,
    scopes: BTreeSet<String>,
}

struct DevIssuerClient {
    client_id: String,
    public_key: PublicJwk,
    grants: BTreeMap<String, DevIssuerGrant>,
}

struct DevIssuerState {
    input: Arc<RunInput>,
    issuer: Weak<Issuer>,
    clients: BTreeMap<String, DevIssuerClient>,
    audience: String,
    expires_at: u64,
}

pub(super) struct DevelopmentIssuerServer {
    pub(super) origin: String,
    pub(super) jwks_uri: String,
    pub(super) token_endpoint: String,
    pub(super) clients_report: Value,
    server: SpawnedServer,
    // Kept outside the server state so Issuer's Tokio runtime drops on the
    // supervisor thread rather than inside the server's runtime.
    _issuer: Arc<Issuer>,
}

impl DevelopmentIssuerServer {
    pub(super) fn start(
        listener: TcpListener,
        root: &Path,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        expires_at: u64,
    ) -> Result<Self> {
        validate_issuer_clients(&input.plan)?;
        let keys_dir = root.join("keys");
        super::private_directory(&keys_dir)?;
        let mut clients: BTreeMap<String, DevIssuerClient> = BTreeMap::new();
        let mut clients_report = serde_json::Map::new();
        for (alias, person) in &input.plan.people {
            let entry = if let Some(existing) = clients.get_mut(&person.client) {
                existing
            } else {
                let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
                let public_key = key.public();
                let encoded = encode_private_jwk(&key)?;
                let key_path = keys_dir.join(&person.client);
                write_private(&key_path, &encoded)?;
                clients_report.insert(
                    person.client.clone(),
                    json!({
                        "key_file": key_path,
                        "resources": Vec::<String>::new(),
                    }),
                );
                clients
                    .entry(person.client.clone())
                    .or_insert(DevIssuerClient {
                        client_id: person.client.clone(),
                        public_key,
                        grants: BTreeMap::new(),
                    })
            };
            for (&product, grant) in &person.grants {
                let resource = input.plan.product(product).audience.clone();
                entry.grants.insert(
                    resource.clone(),
                    DevIssuerGrant {
                        person: alias.clone(),
                        product,
                        scopes: grant.scopes.iter().cloned().collect(),
                    },
                );
                if let Some(resources) = clients_report
                    .get_mut(&person.client)
                    .and_then(|value| value.get_mut("resources"))
                    .and_then(Value::as_array_mut)
                {
                    resources.push(json!(resource));
                }
            }
        }
        for value in clients_report.values_mut() {
            if let Some(resources) = value.get_mut("resources").and_then(Value::as_array_mut) {
                resources.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
        }

        listener.set_nonblocking(true)?;
        let origin = format!("http://{}", listener.local_addr()?);
        let jwks_uri = format!("{origin}/oauth2/jwks");
        let token_endpoint = format!("{origin}/oauth2/token");
        let state = Arc::new(DevIssuerState {
            audience: input.plan.issuer.clone(),
            input,
            issuer: Arc::downgrade(&issuer),
            clients,
            expires_at,
        });
        let app = Router::new()
            .route("/oauth2/jwks", get(dev_jwks))
            .route("/oauth2/token", post(dev_token))
            .layer(DefaultBodyLimit::max(FORM_LIMIT))
            .with_state(state);
        let server = SpawnedServer::start("rstack-dev-issuer", listener, app)?;
        Ok(Self {
            origin,
            jwks_uri,
            token_endpoint,
            clients_report: Value::Object(clients_report),
            server,
            _issuer: issuer,
        })
    }

    pub(super) fn alive(&self) -> bool {
        self.server.alive()
    }

    pub(super) fn error(&self) -> Option<String> {
        self.server.error()
    }

    #[cfg(test)]
    pub(super) fn start_with_blocking_listener_for_test(
        listener: TcpListener,
        issuer: Arc<Issuer>,
    ) -> Result<Self> {
        let origin = format!("http://{}", listener.local_addr()?);
        let server = SpawnedServer::start("rstack-dev-issuer-test", listener, Router::new())?;
        Ok(Self {
            jwks_uri: format!("{origin}/oauth2/jwks"),
            token_endpoint: format!("{origin}/oauth2/token"),
            origin,
            clients_report: json!({}),
            server,
            _issuer: issuer,
        })
    }
}

async fn dev_jwks(State(state): State<Arc<DevIssuerState>>) -> Response {
    let Some(issuer) = state.issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(issuer.public_jwks()),
    )
        .into_response()
}

async fn dev_token(
    State(state): State<Arc<DevIssuerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match tokio::time::timeout(
        Duration::from_secs(5),
        handle_dev_token(state, headers, body),
    )
    .await
    {
        Ok(response) => response,
        Err(_) => oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

fn parse_requested_scopes(raw: &str, granted: &BTreeSet<String>) -> Option<Vec<String>> {
    let mut requested = BTreeSet::new();
    for scope in raw.split_whitespace() {
        if !granted.contains(scope) {
            return None;
        }
        requested.insert(scope.to_owned());
    }
    (!requested.is_empty()).then(|| requested.into_iter().collect())
}

fn authenticate_dev_client<'a>(
    state: &'a DevIssuerState,
    form: &BTreeMap<String, String>,
    now: u64,
) -> Option<&'a DevIssuerClient> {
    if form.get("client_assertion_type").map(String::as_str) != Some(ASSERTION_TYPE) {
        return None;
    }
    let (Some(client_id), Some(assertion)) = (form.get("client_id"), form.get("client_assertion"))
    else {
        return None;
    };
    verify_client_assertion(assertion, &state.audience, now, |_kid| {
        state
            .clients
            .get(client_id.as_str())
            .map(|client| (client, client.client_id.as_str(), &client.public_key))
    })
}

struct VerifiedSubjectToken {
    subject: String,
    exp: u64,
    claims: serde_json::Map<String, Value>,
}

fn subject_token_audience_admitted(aud: Option<&Value>, client: &DevIssuerClient) -> bool {
    let matches_client =
        |value: &str| value == client.client_id || client.grants.contains_key(value);
    match aud {
        Some(Value::String(value)) => matches_client(value),
        Some(Value::Array(values)) if !values.is_empty() => {
            values.iter().all(Value::is_string)
                && values.iter().filter_map(Value::as_str).any(matches_client)
        }
        _ => false,
    }
}

fn verify_subject_token(
    subject_token: &str,
    issuer: &Issuer,
    expected_issuer: &str,
    client: &DevIssuerClient,
    now: u64,
) -> Option<VerifiedSubjectToken> {
    if subject_token.len() > ASSERTION_LIMIT {
        return None;
    }
    let limits = JwsLimits {
        max_compact_bytes: ASSERTION_LIMIT,
        max_header_bytes: 1024,
        max_payload_bytes: 8192,
    };
    let parsed = parse_compact_jws(subject_token, &limits).ok()?;
    let public_key = issuer.public_key();
    if parsed.header().get("alg").and_then(Value::as_str) != Some("ES256")
        || parsed.header().get("typ").and_then(Value::as_str) != Some("at+jwt")
    {
        return None;
    }
    if let Some(expected_kid) = public_key.kid.as_deref() {
        if parsed.header().get("kid").and_then(Value::as_str) != Some(expected_kid) {
            return None;
        }
    }
    let payload = parsed.verify(public_key, &[SigningAlgorithm::Es256]).ok()?;
    let claims = parse_json_strict(payload).ok()?;
    let Value::Object(object) = claims else {
        return None;
    };
    if object.get("iss").and_then(Value::as_str) != Some(expected_issuer) {
        return None;
    }
    if !subject_token_audience_admitted(object.get("aud"), client) {
        return None;
    }
    let sub = object.get("sub").and_then(Value::as_str)?;
    if sub.is_empty() || sub.len() > 256 || sub.chars().any(char::is_control) {
        return None;
    }
    let exp = object.get("exp").and_then(Value::as_u64)?;
    if exp <= now {
        return None;
    }
    if let Some(nbf) = object.get("nbf") {
        let nbf = nbf.as_u64()?;
        if nbf > now.saturating_add(CLOCK_LEEWAY_SECONDS) {
            return None;
        }
    }
    Some(VerifiedSubjectToken {
        subject: sub.to_owned(),
        exp,
        claims: object,
    })
}

async fn handle_dev_token(state: Arc<DevIssuerState>, headers: HeaderMap, body: Bytes) -> Response {
    if !valid_form_request(&headers, &body) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Some(form) = parse_form(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(issuer) = state.issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    match form.get("grant_type").map(String::as_str) {
        Some("client_credentials") => {
            if !has_exact_form_keys(&form, CLIENT_CREDENTIALS_FORM_KEYS) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            }
            let Some(client) = authenticate_dev_client(&state, &form, now) else {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
            };
            let resource = &form["resource"];
            let Some(grant) = client.grants.get(resource.as_str()) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
            };
            let Some(scopes) = parse_requested_scopes(&form["scope"], &grant.scopes) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
            };
            let expires = now
                .saturating_add(TOKEN_LIFETIME_SECONDS)
                .min(state.expires_at);
            if expires <= now {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let Some(person) = state.input.plan.people.get(&grant.person) else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            };
            let Ok(access_token) = issuer
                .sign_client_access(
                    &state.input,
                    person,
                    state.input.plan.product(grant.product),
                    &scopes,
                    expires,
                    TOKEN_LIFETIME_SECONDS,
                )
                .await
            else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            };
            (
                StatusCode::OK,
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::PRAGMA, "no-cache"),
                ],
                Json(json!({
                    "access_token": &*access_token,
                    "token_type": "Bearer",
                    "expires_in": expires.saturating_sub(now),
                    "scope": scopes.join(" "),
                })),
            )
                .into_response()
        }
        Some(TOKEN_EXCHANGE_GRANT_TYPE) => {
            let allowed = BTreeSet::from([
                "grant_type",
                "client_id",
                "client_assertion_type",
                "client_assertion",
                "subject_token",
                "subject_token_type",
                "requested_token_type",
                "resource",
                "scope",
            ]);
            if !form.keys().all(|key| allowed.contains(key.as_str())) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            }
            let (Some(subject_token), Some(subject_token_type), Some(resource), Some(scope)) = (
                form.get("subject_token"),
                form.get("subject_token_type"),
                form.get("resource"),
                form.get("scope"),
            ) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            if !matches!(
                subject_token_type.as_str(),
                ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE
            ) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            }
            if form
                .get("requested_token_type")
                .is_some_and(|value| value != ACCESS_TOKEN_TYPE)
            {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
            }
            let Some(client) = authenticate_dev_client(&state, &form, now) else {
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
            };
            let Some(verified_subject) =
                verify_subject_token(subject_token, &issuer, &state.audience, client, now)
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            let Some(grant) = client.grants.get(resource.as_str()) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_target");
            };
            let Some(scopes) = parse_requested_scopes(scope, &grant.scopes) else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
            };
            let expires = now
                .saturating_add(TOKEN_LIFETIME_SECONDS)
                .min(state.expires_at)
                .min(verified_subject.exp);
            if expires <= now {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            let Some(person_grant) = state
                .input
                .plan
                .people
                .get(&grant.person)
                .and_then(|person| person.grants.get(&grant.product))
            else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            };
            let Ok(access_token) = issuer
                .sign_exchanged(
                    &state.input,
                    grant.product,
                    &verified_subject.subject,
                    &verified_subject.claims,
                    &client.client_id,
                    person_grant,
                    &scopes,
                    expires,
                )
                .await
            else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
            };
            (
                StatusCode::OK,
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::PRAGMA, "no-cache"),
                ],
                Json(json!({
                    "access_token": &*access_token,
                    "issued_token_type": ACCESS_TOKEN_TYPE,
                    "token_type": "Bearer",
                    "expires_in": expires.saturating_sub(now),
                    "scope": scopes.join(" "),
                })),
            )
                .into_response()
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        plan::{Grant, ProductPlan},
        preview::{Build, BuildPlan, MachineCaller, RouteProduct},
        BregAuthority,
    };
    use registry_platform_crypto::{jws::sign_compact_jws, LocalJwkSigner, PrivateJwk};
    use registry_platform_httputil::{OAuthErrorCode, PrivateKeyJwt, TokenProvider};
    use serde_json::{Map, Value};
    use std::net::Ipv4Addr;
    use std::{collections::BTreeMap, path::PathBuf};

    fn grant(profile: &str, scope: &str) -> Grant {
        Grant {
            breg_role: None,
            additional_profiles: Vec::new(),
            profile: profile.to_owned(),
            scopes: vec![scope.to_owned()],
            claims: Map::new(),
        }
    }

    fn plan() -> Plan {
        Plan {
            issuer: "https://identity.example.test/realms/dev".to_owned(),
            external_jwks_uri: None,
            external_breg: None,
            external_scheduling: None,
            products: vec![
                ProductPlan {
                    id: None,
                    product: Product::Breg,
                    project: PathBuf::from("registry"),
                    audience: "urn:dev:breg".to_owned(),
                },
                ProductPlan {
                    id: None,
                    product: Product::Casework,
                    project: PathBuf::from("casework"),
                    audience: "urn:dev:casework".to_owned(),
                },
            ],
            person_audience: None,
            function_identities: BTreeMap::new(),
            connections: BTreeMap::new(),
            source_mocks: BTreeMap::new(),
            ask_on_start: None,
            people: BTreeMap::from([
                (
                    "producer".to_owned(),
                    TestPerson {
                        email_verified: None,
                        client_credentials: false,
                        project_grants: Default::default(),
                        subject: "review-producer".to_owned(),
                        display_name: None,
                        client: "review-producer-client".to_owned(),
                        grants: BTreeMap::from([(
                            Product::Casework,
                            grant("producer", "casework:review:produce"),
                        )]),
                    },
                ),
                (
                    "context-reader".to_owned(),
                    TestPerson {
                        email_verified: None,
                        client_credentials: false,
                        project_grants: Default::default(),
                        subject: "context-reader".to_owned(),
                        display_name: None,
                        client: "context-reader-client".to_owned(),
                        grants: BTreeMap::from([(
                            Product::Breg,
                            grant("casework-review-status", "registry:proposal:review-status"),
                        )]),
                    },
                ),
            ]),
            bindings: Bindings {
                breg_review_authority: Some(BregReviewAuthority {
                    id: "casework".to_owned(),
                    producer: "registry".to_owned(),
                    identity: "producer".to_owned(),
                    run_issuer_binding: None,
                }),
                casework_context_provider: Some(CaseworkContextProvider {
                    id: "registry".to_owned(),
                    identity: "context-reader".to_owned(),
                    action: "reviewed-change".to_owned(),
                    deployment_ref: None,
                }),
                coordinator_review_producer: None,
                coordinator_breg_client: None,
                evidence_source: None,
            },
            automatic_review: false,
            journey_file: PathBuf::from("dev-journeys.yaml"),
            schema_test_people: BTreeMap::new(),
            application: None,
            preview: None,
        }
    }

    fn input(plan: Plan) -> RunInput {
        RunInput {
            authored_digests: None,
            run_id: "0123456789abcdef0123456789abcdef".to_owned(),
            project: PathBuf::from("/tmp/project"),
            application_root: None,
            application_node: None,
            preview: None,
            preview_review_source: None,
            session_binary: None,
            public_origin: None,
            automatic_review: false,
            plan,
            scenarios: Vec::new(),
            scenario_digest: String::new(),
            ttl_seconds: 300,
            schema_people: Vec::new(),
            breg_projects: Default::default(),
            breg_authority: Some(BregAuthority {
                principal: "sub".to_owned(),
                purpose: false,
                requires_postgis: false,
                encrypts_fields: false,
                named_clients: BTreeSet::new(),
                access_profiles: BTreeSet::new(),
            }),
            casework_principals: BTreeMap::from([("producer".to_owned(), "sub".to_owned())]),
            binaries: BTreeMap::new(),
            managed_database: false,
            project_key: None,
            clean: false,
            no_watch: false,
            strict: false,
            issuer_only: false,
        }
    }

    fn claim_preview(scopes: &[&str]) -> RunInput {
        let mut plan = plan();
        plan.bindings = Bindings::default();
        let client = "registry-functions-claim-service";
        let mut claim_grant = grant("business-claim-service", "registry:business:claim");
        claim_grant.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        claim_grant
            .claims
            .insert("registry_actor_kind".to_owned(), json!("service"));
        plan.function_identities.insert(
            "claim-service".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                subject: client.to_owned(),
                client: client.to_owned(),
                display_name: None,
                grants: BTreeMap::from([(Product::Breg, claim_grant)]),
                project_grants: BTreeMap::new(),
            },
        );
        let mut run = input(plan);
        // The function host holds a service credential only for a function a
        // machine caller reaches: Session holds the rest.
        let mut preview = BuildPlan::serving(&[], &["claim"]);
        preview.machine_callers.insert(
            LocalId::new("claim").unwrap(),
            BTreeMap::from([(
                "registry-functions-caller-claim-service".to_owned(),
                MachineCaller {
                    kind: "machine".to_owned(),
                    role: Some(LocalId::new("claim-service").unwrap()),
                },
            )]),
        );
        preview.function_service_products.insert(
            LocalId::new("claim").unwrap(),
            FunctionServiceProducts {
                role: LocalId::new("claim-service").unwrap(),
                products: vec![preview.product.id.clone()],
            },
        );
        run.preview = Some(Build {
            helper: PathBuf::new(),
            plan: preview,
        });
        run
    }

    #[test]
    fn preview_token_endpoint_only_starts_for_a_scoped_role() {
        for (scopes, uses_oauth) in [
            ([].as_slice(), false),
            (["registry:business:claim"].as_slice(), true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let run = Arc::new(claim_preview(scopes));
            let issuer = Arc::new(Issuer::create(root.path()).unwrap());
            let runtime =
                RuntimeBindings::prepare(root.path(), run, issuer, &BTreeMap::new()).unwrap();
            assert_eq!(runtime.server.is_some(), uses_oauth);
            let mut report = json!({});
            runtime.report_client_credentials(&mut report, clock().unwrap() + 300);
            assert_eq!(report, json!({}));
        }
    }

    #[test]
    fn scoped_preview_token_requires_the_bound_scope_and_respects_the_run_expiry() {
        let root = tempfile::tempdir().unwrap();
        let run = Arc::new(claim_preview(&["registry:business:claim"]));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let bindings =
            RuntimeBindings::prepare(root.path(), run.clone(), issuer.clone(), &BTreeMap::new())
                .unwrap();
        let lifetime = clock().unwrap() + 1200;
        let role = "claim-service";
        let product = "registry";
        let config = bindings
            .preview_service_credential(role, product, lifetime)
            .unwrap();
        let provider = PrivateKeyJwt::new(config).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let issued = runtime.block_on(provider.bearer_token()).unwrap();
        let header = issued.authorization_header_value();
        let compact = header.to_str().unwrap().strip_prefix("Bearer ").unwrap();
        let limits = JwsLimits {
            max_compact_bytes: 4096,
            max_header_bytes: 1024,
            max_payload_bytes: 2048,
        };
        let token = parse_compact_jws(compact, &limits).unwrap();
        let claims = parse_json_strict(
            token
                .verify(issuer.public_key(), &[SigningAlgorithm::Es256])
                .unwrap(),
        )
        .unwrap();
        let identity = &run.plan.function_identities[role];
        let audience = &run.plan.product(Product::Breg).audience;
        assert_eq!(claims["iss"], json!(run.plan.issuer));
        assert_eq!(claims["aud"], json!(audience));
        assert_eq!(claims["client_id"], json!(identity.client));
        assert_eq!(claims["sub"], json!(identity.subject));
        assert_eq!(claims["registry_actor_kind"], "service");
        assert_eq!(claims["scope"], "registry:business:claim");
        assert_eq!(claims["exp"], lifetime);

        let config_without_scope = PrivateKeyJwtConfig::new(
            bindings.server.as_ref().unwrap().endpoint.parse().unwrap(),
            &identity.client,
            bindings.preview_services[role][product].key.clone(),
        )
        .with_audience(&run.plan.issuer)
        .with_resource(audience);
        let provider_without_scope = PrivateKeyJwt::new(config_without_scope).unwrap();
        let refusal = runtime
            .block_on(provider_without_scope.bearer_token())
            .unwrap_err();
        assert_eq!(
            refusal,
            TokenError::Refused {
                code: OAuthErrorCode::InvalidScope,
            }
        );
    }

    fn claim_preview_with_branch() -> RunInput {
        let mut run = claim_preview(&["registry:business:claim"]);
        let primary = LocalId::new("primary").unwrap();
        let branch = LocalId::new("branch").unwrap();
        let member = LocalId::new("satellite").unwrap();
        let audience = run.plan.products[0].audience.clone();
        run.plan.person_audience = Some(audience.clone());
        run.plan.products[0].id = Some(primary.clone());
        run.plan.products.push(ProductPlan {
            id: Some(branch.clone()),
            product: Product::Breg,
            project: PathBuf::from("branch"),
            audience: audience.clone(),
        });
        let authority = serde_json::to_value(run.breg_authority.take().unwrap()).unwrap();
        for project in [&primary, &branch] {
            run.breg_projects.insert(
                project.clone(),
                serde_json::from_value(authority.clone()).unwrap(),
            );
        }
        let identity = run
            .plan
            .function_identities
            .get_mut("claim-service")
            .unwrap();
        let primary_grant = identity.grants.remove(&Product::Breg).unwrap();
        identity.project_grants.insert(primary, primary_grant);
        identity.project_grants.insert(
            branch.clone(),
            grant("branch-claim-service", "registry:branch:claim"),
        );
        let preview = &mut run.preview.as_mut().unwrap().plan;
        preview.route_products.push(RouteProduct {
            id: branch,
            kind: "breg".to_owned(),
            function_reference: Some(member.clone()),
            audience,
        });
        preview
            .function_service_products
            .get_mut(&LocalId::new("claim").unwrap())
            .unwrap()
            .products
            .push(member);
        run
    }

    #[test]
    fn scoped_preview_keys_keep_same_audience_registries_separate() {
        let root = tempfile::tempdir().unwrap();
        let run = claim_preview_with_branch();

        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let bindings =
            RuntimeBindings::prepare(root.path(), Arc::new(run), issuer, &BTreeMap::new()).unwrap();
        let expiry = clock().unwrap() + 1200;
        let role = "claim-service";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for product in ["registry", "satellite"] {
            let config = bindings
                .preview_service_credential(role, product, expiry)
                .unwrap();
            let provider = PrivateKeyJwt::new(config).unwrap();
            runtime.block_on(provider.bearer_token()).unwrap();
        }
        let other_grant = bindings
            .preview_service_credential(role, "registry", expiry)
            .unwrap()
            .with_scopes(["registry:branch:claim"]);
        let provider = PrivateKeyJwt::new(other_grant).unwrap();
        assert_eq!(
            runtime.block_on(provider.bearer_token()).unwrap_err(),
            TokenError::Refused {
                code: OAuthErrorCode::InvalidScope,
            }
        );
    }

    #[test]
    fn session_service_keys_select_exact_projects_and_only_issue_during_the_run() {
        use crate::browser::{BrowserClient, BrowserServer};
        use std::{fs, os::unix::fs::PermissionsExt};

        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut run = claim_preview_with_branch();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        run.plan.issuer.clone_from(&origin);
        let audience = run.plan.products[0].audience.clone();
        let role = LocalId::new("claim-service").unwrap();
        let identity = run.plan.function_identities.get_mut(role.as_str()).unwrap();
        let client_id = identity.client.clone();
        let scopes = ["registry:business:claim", "registry:business:read"];
        for (project, grant) in &mut identity.project_grants {
            grant.scopes = scopes.map(str::to_owned).into();
            grant.claims.insert("project".to_owned(), json!(project));
        }
        let mut scope_free = grant("scope-free", "unused");
        scope_free.scopes.clear();
        scope_free
            .claims
            .insert("project".to_owned(), json!("empty"));
        scope_free
            .claims
            .insert("registry_actor_kind".to_owned(), json!("service"));
        let empty = LocalId::new("empty").unwrap();
        run.breg_projects.insert(
            empty.clone(),
            BregAuthority {
                principal: "sub".to_owned(),
                purpose: false,
                requires_postgis: false,
                encrypts_fields: false,
                named_clients: BTreeSet::new(),
                access_profiles: BTreeSet::new(),
            },
        );
        identity.project_grants.insert(empty.clone(), scope_free);
        run.plan.products.push(ProductPlan {
            id: Some(empty.clone()),
            product: Product::Breg,
            project: PathBuf::from("empty"),
            audience: audience.clone(),
        });
        let preview = &mut run.preview.as_mut().unwrap().plan;
        preview.route_products.push(RouteProduct {
            id: empty.clone(),
            kind: "breg".to_owned(),
            function_reference: None,
            audience: audience.clone(),
        });
        let authority = preview
            .function_service_products
            .values_mut()
            .next()
            .unwrap();
        authority.products.push(empty);
        let authority = authority.clone();
        let (registrations, keys) = prepare_session_service_clients(
            root.path(),
            &run,
            [&authority, &authority].into_iter(),
        )
        .unwrap();
        assert_eq!(registrations.len(), 3);
        let key_for = |reference: &str| {
            let reference = LocalId::new(reference).unwrap();
            let key_ref = &keys[&role][&reference];
            assert_eq!(
                key_ref.provider(),
                registry_platform_config::SecretProvider::File
            );
            let name = key_ref.name();
            assert!(name.starts_with("session-function-key-"));
            assert!(name.len() <= 64);
            let path = root.path().join(name);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let bytes = Zeroizing::new(fs::read(path).unwrap());
            serde_json::from_slice::<PrivateJwk>(&bytes).unwrap()
        };
        let primary_key = key_for("registry");
        let branch_key = key_for("satellite");
        let empty_key = key_for("empty");
        assert_ne!(primary_key.kid, branch_key.kid);
        assert_ne!(primary_key.kid, empty_key.kid);
        assert_ne!(branch_key.kid, empty_key.kid);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let server = BrowserServer::start_preview(
            listener,
            Arc::new(run),
            issuer.clone(),
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec!["http://127.0.0.1:4000".to_owned()],
            },
            BTreeSet::from(["producer".to_owned()]),
            BTreeSet::from(["primary".to_owned()]),
            registrations,
        )
        .unwrap();
        let endpoint = format!("{origin}/token");
        let config = |key: &PrivateJwk| {
            PrivateKeyJwtConfig::new(endpoint.parse().unwrap(), &client_id, key.clone())
                .with_audience(&origin)
                .with_resource(&audience)
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let refuse = |config, code| {
            let provider = PrivateKeyJwt::new(config).unwrap();
            assert_eq!(
                runtime.block_on(provider.bearer_token()).unwrap_err(),
                TokenError::Refused { code }
            );
        };
        refuse(config(&empty_key), OAuthErrorCode::InvalidGrant);
        let expires = clock().unwrap() + 120;
        server.activate(expires);
        for (key, project, requested) in [
            (&primary_key, "primary", scopes.as_slice()),
            (&branch_key, "branch", scopes.as_slice()),
            (&empty_key, "empty", [].as_slice()),
        ] {
            let mut config = config(key);
            if !requested.is_empty() {
                config = config.with_scopes(requested.iter().copied());
            }
            let provider = PrivateKeyJwt::new(config).unwrap();
            let issued = runtime.block_on(provider.bearer_token()).unwrap();
            let header = issued.authorization_header_value();
            let compact = header.to_str().unwrap().strip_prefix("Bearer ").unwrap();
            let token = parse_compact_jws(
                compact,
                &JwsLimits {
                    max_compact_bytes: 4096,
                    max_header_bytes: 1024,
                    max_payload_bytes: 2048,
                },
            )
            .unwrap();
            let claims = parse_json_strict(
                token
                    .verify(issuer.public_key(), &[SigningAlgorithm::Es256])
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(claims["project"], project);
            assert_eq!(claims["aud"], audience);
            assert_eq!(claims["client_id"], client_id);
            assert_eq!(claims["scope"], requested.join(" "));
            assert_eq!(claims["exp"], expires);
        }
        refuse(config(&primary_key), OAuthErrorCode::InvalidScope);
        refuse(
            config(&primary_key).with_scopes([scopes[0]]),
            OAuthErrorCode::InvalidScope,
        );
        refuse(
            config(&empty_key).with_scopes(scopes),
            OAuthErrorCode::InvalidScope,
        );
        refuse(
            config(&empty_key).with_resource("urn:dev:casework"),
            OAuthErrorCode::InvalidTarget,
        );
        refuse(
            config(&empty_key).with_audience(&endpoint),
            OAuthErrorCode::InvalidClient,
        );
        server.activate(clock().unwrap().saturating_sub(1));
        refuse(config(&empty_key), OAuthErrorCode::InvalidGrant);
    }

    #[test]
    fn validation_refuses_missing_grants() {
        let mut value = plan();
        value.people.get_mut("producer").unwrap().grants.clear();
        let error = value.bindings.validate(&value).unwrap_err().to_string();
        assert!(
            error.contains("/bindings/bregReviewAuthority/identity"),
            "{error}"
        );
    }

    #[test]
    fn bindings_in_any_order_are_accepted() {
        let mut value = plan();
        value.products.reverse();
        value.bindings.validate(&value).unwrap();
    }

    #[test]
    fn bound_grant_scopes_must_be_requestable_through_the_shared_oauth_client() {
        // Each bound product requests the identity's scopes through the shared
        // OAuth client, which refuses this list before the run could start.
        let too_long = (0..17)
            .map(|index| format!("{index:02}{}", "s".repeat(254)))
            .collect::<Vec<_>>();
        let mut value = plan();
        value
            .people
            .get_mut("producer")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .scopes
            .clone_from(&too_long);
        let error = value.bindings.validate(&value).unwrap_err().to_string();
        assert!(error.contains("/people/producer/roles"), "{error}");
        assert!(error.contains("4096"), "{error}");

        let mut value = plan();
        value
            .people
            .get_mut("context-reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .scopes
            .clear();
        let error = value.bindings.validate(&value).unwrap_err().to_string();
        assert!(error.contains("/people/context-reader/roles"), "{error}");

        // A person no binding names keeps the plan's own scope rule.
        let mut value = plan();
        value.bindings.breg_review_authority = None;
        value
            .people
            .get_mut("producer")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .scopes = too_long;
        value.bindings.validate(&value).unwrap();
    }

    #[test]
    fn run_issuer_preflight_resolves_both_binding_audiences_without_changing_the_plan() {
        let mut value = plan();
        value.issuer = "run".to_owned();
        for (product, pointer) in [
            (
                Product::Breg,
                "/reviewAuthorities/casework/privateKeyJwt/assertionAudience",
            ),
            (
                Product::Casework,
                "/contextProviders/registry/clientAssertionAudience",
            ),
        ] {
            let mut config = json!({});
            render_for_check(&value, product, &mut config);
            assert_eq!(config.pointer(pointer).unwrap(), CHECK_ORIGIN);
        }
        assert_eq!(value.issuer, "run");
    }

    #[test]
    fn run_source_opt_in_is_closed() {
        let mut value = plan();
        value
            .bindings
            .breg_review_authority
            .as_mut()
            .unwrap()
            .run_issuer_binding = Some(RunIssuerBinding {
            producer: RunProducer {
                expected_issuer: value.issuer.clone(),
                expected_profile: "producer".to_owned(),
                expected_subject: "review-producer".to_owned(),
            },
            initiator: None,
        });

        let json = serde_json::to_value(&value.bindings).unwrap();
        let mut invalid = json.clone();
        invalid["bregReviewAuthority"]["runIssuerBinding"]["initiator"] =
            json!({"expectedIssuer":"https://example.test","trust":"selected-subjects"});
        assert!(serde_json::from_value::<Bindings>(invalid).is_err());
        let mut invalid = json;
        invalid["bregReviewAuthority"]["runIssuerBinding"]["unknown"] = json!(true);
        assert!(serde_json::from_value::<Bindings>(invalid).is_err());
    }

    #[test]
    fn a_casework_refusal_lands_on_the_plan_field_that_produced_the_member() {
        let value = plan();
        let binding = value.bindings.casework_context_provider.as_ref().unwrap();
        for (member, field) in [
            ("/statusProfile", "/people/context-reader/roles"),
            (
                "/humanSourceAuthentication/audience",
                "/products/0/audience",
            ),
            ("/clientAssertionAudience", "/issuer"),
            ("/resource", "/products/0/audience"),
            ("/scopes", "/people/context-reader/roles"),
            ("/scopes/0", "/people/context-reader/roles"),
            ("/baseUrl", "/bindings/caseworkContextProvider"),
            ("/tokenEndpoint", "/bindings/caseworkContextProvider"),
            ("/clientIdRef", "/bindings/caseworkContextProvider"),
            ("", "/bindings/caseworkContextProvider"),
        ] {
            assert_eq!(
                casework_binding_field(&value, binding, member),
                field,
                "{member}"
            );
        }
    }

    fn review_origins() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("breg".to_owned(), "http://127.0.0.1:31001".to_owned()),
            ("casework".to_owned(), "http://127.0.0.1:31002".to_owned()),
        ])
    }

    #[test]
    fn stopping_the_token_server_does_not_wait_for_an_unfinished_request() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let origins = review_origins();
        let runtime =
            RuntimeBindings::prepare(root.path(), Arc::new(input(plan())), issuer, &origins)
                .unwrap();
        let endpoint = runtime.server.as_ref().unwrap().endpoint.clone();
        let address = endpoint
            .trim_start_matches("http://")
            .trim_end_matches("/oauth2/token")
            .to_owned();
        let mut client = std::net::TcpStream::connect(address).unwrap();
        client
            .write_all(
                b"POST /oauth2/token HTTP/1.1\r\nHost: localhost\r\n\
                  Content-Type: application/x-www-form-urlencoded\r\n\
                  Content-Length: 100\r\n\r\ngrant_type=",
            )
            .unwrap();
        thread::sleep(Duration::from_millis(200));

        let (stopped, wait) = std::sync::mpsc::channel();
        thread::spawn(move || {
            drop(runtime);
            let _ = stopped.send(());
        });
        assert!(
            wait.recv_timeout(Duration::from_secs(10)).is_ok(),
            "the token server waited for a client that never finished its request"
        );
        drop(client);
    }

    async fn sign_assertion(
        key: &PrivateJwk,
        client: &str,
        audience: &str,
        issued_at: u64,
        jti: &str,
    ) -> String {
        sign_typed_assertion(
            key,
            CLIENT_ASSERTION_TYP,
            client,
            json!(audience),
            issued_at,
            jti,
        )
        .await
    }

    async fn sign_typed_assertion(
        key: &PrivateJwk,
        typ: &str,
        client: &str,
        audience: Value,
        issued_at: u64,
        jti: &str,
    ) -> String {
        let signer = LocalJwkSigner::new(key.clone()).unwrap();
        let claims = serde_json::to_vec(&json!({
            "iss": client, "sub": client, "aud": audience,
            "iat": issued_at, "exp": issued_at + 60, "jti": jti,
        }))
        .unwrap();
        sign_compact_jws(
            Map::from_iter([("typ".to_owned(), Value::String(typ.to_owned()))]),
            &claims,
            &signer,
        )
        .await
        .unwrap()
    }

    /// RFC 10070 section 4: the endpoint takes the issuer identifier as the
    /// assertion's only audience and refuses its own token endpoint URL and
    /// more than one audience. It accepts the issuer as one string only and
    /// refuses an audience array, a local choice rather than an RFC
    /// requirement. It accepts the `client-authentication+jwt` type and, as
    /// that section recommends, does not refuse an assertion typed `JWT`; any
    /// other type is refused.
    #[test]
    fn preview_coordinator_issuer_accepts_only_its_own_client_and_function_scopes() {
        let root = tempfile::tempdir().unwrap();
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let audience = "urn:registry:service:permits:functions";
        let issuer_id = "https://preview.example";
        let client_id = "coordinator-permit-flow";
        let server = start_preview_coordinator_issuer(
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
            &issuer,
            issuer_id,
            audience.to_owned(),
            vec![PreviewCoordinatorClient {
                client_id: client_id.to_owned(),
                public_key: key.public(),
                scopes: BTreeSet::from(["function:digest".to_owned()]),
            }],
        )
        .unwrap();
        let provider = |resource: &str, scope: &str| {
            PrivateKeyJwt::new(
                PrivateKeyJwtConfig::new(
                    url::Url::parse(&server.endpoint).unwrap(),
                    client_id,
                    key.clone(),
                )
                .with_audience(issuer_id)
                .with_resource(resource.to_owned())
                .with_scopes([scope.to_owned()]),
            )
            .unwrap()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let token = provider(audience, "function:digest")
                .bearer_token()
                .await
                .unwrap();
            let authorization = token.authorization_header_value();
            let access = authorization
                .to_str()
                .unwrap()
                .strip_prefix("Bearer ")
                .unwrap();
            let jws = parse_compact_jws(access, &JwsLimits::default()).unwrap();
            let data = jws
                .verify(issuer.public_key(), &[SigningAlgorithm::Es256])
                .unwrap();
            let claims = parse_json_strict(data).unwrap();
            assert_eq!(claims["registry_actor_kind"], "service");
            assert_eq!(claims["client_id"], client_id);
            assert_eq!(claims["aud"], audience);
            assert_eq!(claims["scope"], "function:digest");
            assert!(provider(audience, "function:other")
                .bearer_token()
                .await
                .is_err());
            assert!(provider("urn:example:other", "function:digest")
                .bearer_token()
                .await
                .is_err());
        });
    }

    #[test]
    fn endpoint_takes_the_issuer_as_the_only_audience_and_accepts_both_assertion_types() {
        let root = tempfile::tempdir().unwrap();
        let input = Arc::new(input(plan()));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let origins = review_origins();
        let runtime =
            RuntimeBindings::prepare(root.path(), input.clone(), issuer, &origins).unwrap();
        let endpoint = runtime.server.as_ref().unwrap().endpoint.clone();
        let encoded =
            Zeroizing::new(std::fs::read(root.path().join("casework-context-client-key")).unwrap());
        let key = PrivateJwk::parse(std::str::from_utf8(&encoded).unwrap()).unwrap();
        let now = clock().unwrap();
        let request_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let issuer_id = input.plan.issuer.clone();
        for (case, typ, audience, status) in [
            (
                "explicit-type",
                CLIENT_ASSERTION_TYP,
                json!(issuer_id),
                StatusCode::OK,
            ),
            ("generic-type", "JWT", json!(issuer_id), StatusCode::OK),
            (
                "other-type",
                "at+jwt",
                json!(issuer_id),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "token-endpoint",
                CLIENT_ASSERTION_TYP,
                json!(endpoint),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "issuer-in-an-array",
                CLIENT_ASSERTION_TYP,
                json!([issuer_id]),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "two-audiences",
                CLIENT_ASSERTION_TYP,
                json!([issuer_id, endpoint]),
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let assertion = request_runtime.block_on(sign_typed_assertion(
                &key,
                typ,
                "context-reader-client",
                audience,
                now,
                case,
            ));
            let form = [
                ("grant_type", "client_credentials"),
                ("client_id", "context-reader-client"),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.as_str()),
                ("resource", "urn:dev:breg"),
                ("scope", "registry:proposal:review-status"),
            ];
            let response = request_runtime
                .block_on(client.post(&endpoint).form(&form).send())
                .unwrap();
            assert_eq!(response.status(), status, "{case}");
        }
    }

    #[test]
    fn endpoint_accepts_a_repeated_assertion_and_refuses_tampering_and_wrong_resource() {
        exercise_endpoint(plan());
    }

    #[test]
    fn allocated_run_issuer_endpoint_keeps_exact_assertion_audience_and_resource_checks() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut value = plan();
        let expected_issuer = value.issuer.clone();
        value.issuer = format!("http://{}", listener.local_addr().unwrap());
        value
            .bindings
            .breg_review_authority
            .as_mut()
            .unwrap()
            .run_issuer_binding = Some(RunIssuerBinding {
            producer: RunProducer {
                expected_issuer,
                expected_profile: "producer".to_owned(),
                expected_subject: "review-producer".to_owned(),
            },
            initiator: None,
        });
        assert!(value.application.is_none() && value.paired_run_binding());
        exercise_endpoint(value);
    }

    fn exercise_endpoint(plan: Plan) {
        let root = tempfile::tempdir().unwrap();
        let input = Arc::new(input(plan));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let origins = review_origins();
        let runtime =
            RuntimeBindings::prepare(root.path(), input.clone(), issuer, &origins).unwrap();
        let endpoint = runtime.server.as_ref().unwrap().endpoint.clone();
        let encoded =
            Zeroizing::new(std::fs::read(root.path().join("casework-context-client-key")).unwrap());
        let key = PrivateJwk::parse(std::str::from_utf8(&encoded).unwrap()).unwrap();
        let now = clock().unwrap();
        let request_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let provider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                endpoint.parse().unwrap(),
                "context-reader-client",
                key.clone(),
            )
            .with_audience(input.plan.issuer.clone())
            .with_resource("urn:dev:breg")
            .with_scopes(vec!["registry:proposal:review-status".to_owned()]),
        )
        .unwrap();
        request_runtime
            .block_on(provider.bearer_token())
            .expect("the maintained private-key JWT client obtains a token");
        for wrong_audience in [CHECK_ORIGIN, "https://other.example.test"] {
            let wrong_provider = PrivateKeyJwt::new(
                PrivateKeyJwtConfig::new(
                    endpoint.parse().unwrap(),
                    "context-reader-client",
                    key.clone(),
                )
                .with_audience(wrong_audience)
                .with_resource("urn:dev:breg")
                .with_scopes(vec!["registry:proposal:review-status".to_owned()]),
            )
            .unwrap();
            assert!(request_runtime
                .block_on(wrong_provider.bearer_token())
                .is_err());
        }

        let assertion = request_runtime.block_on(sign_assertion(
            &key,
            "context-reader-client",
            &input.plan.issuer,
            now,
            "assertion-once",
        ));
        let client = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .unwrap();
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", "context-reader-client"),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", assertion.as_str()),
            ("resource", "urn:dev:breg"),
            ("scope", "registry:proposal:review-status"),
        ];
        let response = request_runtime
            .block_on(client.post(&endpoint).form(&form).send())
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let replay = request_runtime
            .block_on(client.post(&endpoint).form(&form).send())
            .unwrap();
        // The token server is local to a run, so it keeps no replay cache.
        assert_eq!(replay.status(), StatusCode::OK);

        let mut tampered = assertion.clone().into_bytes();
        let last = tampered.last_mut().unwrap();
        *last = if *last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        let invalid = [
            ("grant_type", "client_credentials"),
            ("client_id", "context-reader-client"),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", tampered.as_str()),
            ("resource", "urn:dev:breg"),
            ("scope", "registry:proposal:review-status"),
        ];
        let response = request_runtime
            .block_on(client.post(&endpoint).form(&invalid).send())
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let second = request_runtime.block_on(sign_assertion(
            &key,
            "context-reader-client",
            &input.plan.issuer,
            now,
            "wrong-resource",
        ));
        let wrong = [
            ("grant_type", "client_credentials"),
            ("client_id", "context-reader-client"),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", second.as_str()),
            ("resource", "urn:dev:casework"),
            ("scope", "registry:proposal:review-status"),
        ];
        let response = request_runtime
            .block_on(client.post(&endpoint).form(&wrong).send())
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn human_source_runtime_audience_is_always_configured_for_context_provider() {
        let mut value = serde_json::to_value(plan()).unwrap();
        value["issuer"] = json!("run");
        value["application"] = json!({
            "client":"browser-client", "callbackPath":"/callback", "healthPath":"/health",
            "entry":"entry.js", "prepare":"prepare.js", "checker":"checker.js", "deployment":"deployment.json",
            "configSchema":"example/host-run/v1", "configEnvironment":"HOST_CONFIG", "prepareVersion":"example1"
        });
        let mut output = json!({});
        render_for_check(
            &serde_json::from_value(value.clone()).unwrap(),
            Product::Casework,
            &mut output,
        );
        assert_eq!(
            output["contextProviders"]["registry"]["humanSourceAuthentication"]["audience"],
            "urn:dev:breg"
        );
        value["application"]["caseworkSourceCredentialRoles"] = json!(["reviewer"]);
        let mut output = json!({});
        render_for_check(
            &serde_json::from_value(value).unwrap(),
            Product::Casework,
            &mut output,
        );
        assert_eq!(
            output["contextProviders"]["registry"]["humanSourceAuthentication"]["audience"],
            "urn:dev:breg"
        );
    }

    #[test]
    fn casework_runtime_uses_the_projected_deployment_ref() {
        let mut plan = plan();
        let provider = plan.bindings.casework_context_provider.as_mut().unwrap();
        provider.deployment_ref = Some("local-source-slot".into());
        let mut output = json!({});
        render_for_check(&plan, Product::Casework, &mut output);
        assert!(output["contextProviders"].get("registry").is_none());
        assert_eq!(
            output["contextProviders"]["local-source-slot"]["statusProfile"],
            "casework-review-status",
        );
    }

    #[test]
    fn preview_casework_uses_the_private_review_door_for_human_reads() {
        let plan = plan();
        let mut output = json!({});
        render_for_check(&plan, Product::Casework, &mut output);
        render_preview_review(&plan, "http://127.0.0.1:8091", "reviewer", &mut output);
        let provider = &output["contextProviders"]["registry"];
        assert_eq!(
            provider["humanSourceReads"],
            json!({
                "mode": "session",
                "readUrl": "http://127.0.0.1:8091/source/",
                "accessProfile": "reviewer",
            }),
        );
        assert!(provider.get("humanSourceAuthentication").is_none());
        assert_eq!(provider["statusProfile"], "casework-review-status");
        assert_ne!(provider["baseUrl"], provider["humanSourceReads"]["readUrl"]);
    }

    #[test]
    fn configure_writes_native_product_bindings() {
        let root = tempfile::tempdir().unwrap();
        let input = Arc::new(input(plan()));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let origins = review_origins();
        let runtime = RuntimeBindings::prepare(root.path(), input, issuer, &origins).unwrap();
        let mut breg = json!({});
        runtime.configure(Product::Breg, &mut breg);
        assert_eq!(
            breg["reviewAuthorities"]["casework"]["endpoint"],
            "http://127.0.0.1:31002"
        );
        assert_eq!(
            breg["reviewAuthorities"]["casework"]["privateKeyJwt"]["resource"],
            "urn:dev:casework"
        );
        assert!(breg["reviewAuthorities"]["casework"]["tokenRef"].is_null());

        let mut casework = json!({});
        runtime.configure(Product::Casework, &mut casework);
        assert_eq!(
            casework["contextProviders"]["registry"]["baseUrl"],
            "http://127.0.0.1:31001"
        );
        assert_eq!(
            casework["contextProviders"]["registry"]["statusProfile"],
            "casework-review-status"
        );
    }

    #[test]
    fn development_issuer_serves_jwks_client_credentials_and_rfc8693_token_exchange() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut dev_plan = plan();
        dev_plan.issuer = origin.clone();
        dev_plan.people.insert(
            "citizen".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "citizen-subject-42".to_owned(),
                display_name: None,
                client: "citizen-portal".to_owned(),
                grants: BTreeMap::from([(
                    Product::Breg,
                    Grant {
                        breg_role: None,
                        additional_profiles: Vec::new(),
                        profile: "citizen".to_owned(),
                        scopes: vec!["records:get".to_owned()],
                        claims: Map::new(),
                    },
                )]),
            },
        );
        dev_plan
            .people
            .get_mut("context-reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .scopes = vec![
            "registry:proposal:review-status".to_owned(),
            "records:get".to_owned(),
        ];

        let mut run_input = input(dev_plan);
        run_input.issuer_only = true;
        run_input.breg_authority.as_mut().unwrap().principal = "registry_principal".to_owned();
        let input = Arc::new(run_input);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let now = clock().unwrap();
        let run_expires = now + 3600;
        let server = DevelopmentIssuerServer::start(
            listener,
            root.path(),
            input.clone(),
            issuer.clone(),
            run_expires,
        )
        .unwrap();

        // Key files are owner-only (0600) inside an owner-only (0700) keys directory.
        let key_path = PathBuf::from(
            server.clients_report["context-reader-client"]["key_file"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(root.path().join("keys"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client();

        // 1. GET /oauth2/jwks returns ES256 public JWK with Cache-Control: no-store.
        let jwks_resp = runtime
            .block_on(client.get(&server.jwks_uri).send())
            .unwrap();
        assert_eq!(jwks_resp.status(), StatusCode::OK);
        assert_eq!(
            jwks_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let jwks: Value = runtime.block_on(jwks_resp.json()).unwrap();
        assert_eq!(jwks["keys"][0]["alg"], "ES256");
        assert!(jwks["keys"][0].get("d").is_none());

        let sign_assertion = |key_file: &Path, client_id: &str, aud: &str| -> String {
            let key_text = std::fs::read_to_string(key_file).unwrap();
            let private = PrivateJwk::parse(&key_text).unwrap();
            let signer = LocalJwkSigner::new(private).unwrap();
            let issued = clock().unwrap();
            let claims = json!({
                "iss": client_id,
                "sub": client_id,
                "aud": aud,
                "iat": issued,
                "exp": issued + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            });
            let header = json!({"typ": CLIENT_ASSERTION_TYP});
            runtime
                .block_on(sign_compact_jws(
                    header.as_object().unwrap().clone(),
                    &serde_json::to_vec(&claims).unwrap(),
                    &signer,
                ))
                .unwrap()
        };
        let decode_payload = |jwt: &str| -> Value {
            let payload = jwt.split('.').nth(1).unwrap();
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
        };

        // 2. client_credentials with scope subset issues ES256 at+jwt carrying registry_posture=development.
        let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
        let cc_resp = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("resource", "urn:dev:breg"),
                        ("scope", "records:get"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(cc_resp.status(), StatusCode::OK);
        assert_eq!(
            cc_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let cc_body: Value = runtime.block_on(cc_resp.json()).unwrap();
        assert_eq!(cc_body["token_type"], "Bearer");
        assert_eq!(cc_body["scope"], "records:get");
        let cc_claims = decode_payload(cc_body["access_token"].as_str().unwrap());
        assert_eq!(cc_claims["iss"], server.origin);
        assert_eq!(cc_claims["aud"], "urn:dev:breg");
        assert_eq!(cc_claims["sub"], "context-reader");
        assert_eq!(cc_claims["registry_principal"], "context-reader");
        assert_eq!(cc_claims["client_id"], "context-reader-client");
        assert_eq!(cc_claims["scope"], "records:get");
        assert_eq!(cc_claims["registry_posture"], "development");

        // 3. RFC 8693 token exchange preserves subject_token.sub, caps expiry, sets registry_assertion_issuer & registry_posture.
        let short_exp = clock().unwrap() + 42;
        let subject_token = issuer
            .token(
                &input,
                &input.plan.people["citizen"],
                Product::Breg,
                short_exp,
            )
            .unwrap();
        for subject_type in [ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE] {
            let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
            let ex_resp = runtime
                .block_on(
                    client
                        .post(&server.token_endpoint)
                        .form(&[
                            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                            ("client_id", "context-reader-client"),
                            ("client_assertion_type", ASSERTION_TYPE),
                            ("client_assertion", assertion.as_str()),
                            ("subject_token", &*subject_token),
                            ("subject_token_type", subject_type),
                            ("requested_token_type", ACCESS_TOKEN_TYPE),
                            ("resource", "urn:dev:breg"),
                            ("scope", "records:get"),
                        ])
                        .send(),
                )
                .unwrap();
            assert_eq!(ex_resp.status(), StatusCode::OK, "{subject_type}");
            let ex_body: Value = runtime.block_on(ex_resp.json()).unwrap();
            assert_eq!(ex_body["issued_token_type"], ACCESS_TOKEN_TYPE);
            assert_eq!(ex_body["token_type"], "Bearer");
            assert_eq!(ex_body["scope"], "records:get");
            let ex_claims = decode_payload(ex_body["access_token"].as_str().unwrap());
            assert_eq!(ex_claims["iss"], server.origin);
            assert_eq!(ex_claims["aud"], "urn:dev:breg");
            assert_eq!(ex_claims["sub"], "citizen-subject-42");
            assert_eq!(ex_claims["registry_principal"], "citizen-subject-42");
            assert_eq!(ex_claims["client_id"], "context-reader-client");
            assert_eq!(ex_claims["registry_assertion_issuer"], server.origin);
            assert_eq!(ex_claims["registry_posture"], "development");
            assert!(
                ex_claims["exp"].as_u64().unwrap() <= short_exp,
                "exchanged token must not outlive subject_token"
            );
        }

        // 4. Negative controls: actor_token refused, wrong assertion aud refused, forged subject_token refused,
        // unauthorized resource refused, scope escalation refused.
        let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
        let with_actor = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", &*subject_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("actor_token", &*subject_token),
                        ("resource", "urn:dev:breg"),
                        ("scope", "records:get"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(with_actor.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            runtime.block_on(with_actor.json::<Value>()).unwrap()["error"],
            "invalid_request"
        );

        let wrong_aud = sign_assertion(&key_path, "context-reader-client", &server.token_endpoint);
        let bad_client = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", wrong_aud.as_str()),
                        ("subject_token", &*subject_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:breg"),
                        ("scope", "records:get"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(bad_client.status(), StatusCode::UNAUTHORIZED);

        let other_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let forged = runtime
            .block_on(sign_compact_jws(
                json!({"typ": "at+jwt"}).as_object().unwrap().clone(),
                &serde_json::to_vec(&json!({
                    "iss": server.origin,
                    "sub": "citizen-subject-42",
                    "exp": clock().unwrap() + 120,
                }))
                .unwrap(),
                &LocalJwkSigner::new(other_key).unwrap(),
            ))
            .unwrap();
        let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
        let bad_subject = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", forged.as_str()),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:breg"),
                        ("scope", "records:get"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(bad_subject.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            runtime.block_on(bad_subject.json::<Value>()).unwrap()["error"],
            "invalid_grant"
        );

        let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
        let bad_target = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", &*subject_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:casework"),
                        ("scope", "records:get"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(bad_target.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            runtime.block_on(bad_target.json::<Value>()).unwrap()["error"],
            "invalid_target"
        );

        let assertion = sign_assertion(&key_path, "context-reader-client", &server.origin);
        let bad_scope = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "context-reader-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", &*subject_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:breg"),
                        ("scope", "records:admin"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(bad_scope.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            runtime.block_on(bad_scope.json::<Value>()).unwrap()["error"],
            "invalid_scope"
        );
    }

    #[test]
    fn validate_issuer_clients_refuses_ambiguous_client_product_grants_and_unsafe_names() {
        let mut dev_plan = plan();
        dev_plan.people.insert(
            "duplicate-producer".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "other-producer".to_owned(),
                display_name: None,
                client: "review-producer-client".to_owned(),
                grants: BTreeMap::from([(
                    Product::Casework,
                    grant("producer", "casework:review:produce"),
                )]),
            },
        );
        let err = validate_issuer_clients(&dev_plan).unwrap_err().to_string();
        assert!(err.contains("distinct clients"), "{err}");

        let mut bad_name = plan();
        bad_name.people.get_mut("producer").unwrap().client = "../escape".to_owned();
        let err = validate_issuer_clients(&bad_name).unwrap_err().to_string();
        assert!(err.contains("key filename"), "{err}");
    }

    #[test]
    fn token_exchange_carries_subject_identity_claims_instead_of_exchanging_clients() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut dev_plan = plan();
        dev_plan.issuer = origin.clone();
        dev_plan
            .people
            .get_mut("producer")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .claims = Map::from_iter([
            ("casework_principal".to_owned(), json!("producer-principal")),
            ("registry_actor_kind".to_owned(), json!("service")),
        ]);
        dev_plan.people.insert(
            "staff".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "staff-subject".to_owned(),
                display_name: None,
                client: "staff-portal".to_owned(),
                grants: BTreeMap::from([(
                    Product::Casework,
                    Grant {
                        breg_role: None,
                        additional_profiles: Vec::new(),
                        profile: "staff".to_owned(),
                        scopes: vec!["casework:staff".to_owned()],
                        claims: Map::from_iter([
                            ("casework_principal".to_owned(), json!("staff-principal")),
                            ("registry_actor_kind".to_owned(), json!("human")),
                        ]),
                    },
                )]),
            },
        );
        dev_plan.people.insert(
            "minimal-staff".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "minimal-staff-subject".to_owned(),
                display_name: None,
                client: "minimal-staff-portal".to_owned(),
                grants: BTreeMap::from([(
                    Product::Casework,
                    Grant {
                        breg_role: None,
                        additional_profiles: Vec::new(),
                        profile: "staff".to_owned(),
                        scopes: vec!["casework:staff".to_owned()],
                        claims: Map::new(),
                    },
                )]),
            },
        );

        let mut run_input = input(dev_plan);
        run_input.issuer_only = true;
        run_input.casework_principals = BTreeMap::from([
            ("producer".to_owned(), "casework_principal".to_owned()),
            ("staff".to_owned(), "casework_principal".to_owned()),
        ]);
        let input = Arc::new(run_input);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let run_expires = clock().unwrap() + 3600;
        let server = DevelopmentIssuerServer::start(
            listener,
            root.path(),
            input.clone(),
            issuer.clone(),
            run_expires,
        )
        .unwrap();

        let key_path = PathBuf::from(
            server.clients_report["review-producer-client"]["key_file"]
                .as_str()
                .unwrap(),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client();
        let sign_assertion = || -> String {
            let key_text = std::fs::read_to_string(&key_path).unwrap();
            let private = PrivateJwk::parse(&key_text).unwrap();
            let signer = LocalJwkSigner::new(private).unwrap();
            let issued = clock().unwrap();
            let claims = json!({
                "iss": "review-producer-client",
                "sub": "review-producer-client",
                "aud": server.origin,
                "iat": issued,
                "exp": issued + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            });
            runtime
                .block_on(sign_compact_jws(
                    json!({"typ": CLIENT_ASSERTION_TYP})
                        .as_object()
                        .unwrap()
                        .clone(),
                    &serde_json::to_vec(&claims).unwrap(),
                    &signer,
                ))
                .unwrap()
        };
        let decode_payload = |jwt: &str| -> Value {
            let payload = jwt.split('.').nth(1).unwrap();
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
        };

        // Service client exchanging a human staff token preserves the human's principal and actor kind.
        let staff_token = issuer
            .token(
                &input,
                &input.plan.people["staff"],
                Product::Casework,
                run_expires,
            )
            .unwrap();
        let assertion = sign_assertion();
        let response = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "review-producer-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", &*staff_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:casework"),
                        ("scope", "casework:review:produce"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = runtime.block_on(response.json()).unwrap();
        let claims = decode_payload(body["access_token"].as_str().unwrap());
        assert_eq!(claims["sub"], "staff-subject");
        assert_eq!(claims["casework_principal"], "staff-subject");
        assert_eq!(claims["registry_actor_kind"], "human");
        assert_eq!(claims["client_id"], "review-producer-client");
        assert_eq!(claims["aud"], "urn:dev:casework");
        assert_eq!(claims["scope"], "casework:review:produce");

        // When the subject token omits those claims, the exchanging client's identity claims do not leak.
        let minimal_token = issuer
            .token(
                &input,
                &input.plan.people["minimal-staff"],
                Product::Casework,
                run_expires,
            )
            .unwrap();
        let assertion = sign_assertion();
        let response = runtime
            .block_on(
                client
                    .post(&server.token_endpoint)
                    .form(&[
                        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                        ("client_id", "review-producer-client"),
                        ("client_assertion_type", ASSERTION_TYPE),
                        ("client_assertion", assertion.as_str()),
                        ("subject_token", &*minimal_token),
                        ("subject_token_type", ACCESS_TOKEN_TYPE),
                        ("resource", "urn:dev:casework"),
                        ("scope", "casework:review:produce"),
                    ])
                    .send(),
            )
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = runtime.block_on(response.json()).unwrap();
        let claims = decode_payload(body["access_token"].as_str().unwrap());
        assert_eq!(claims["sub"], "minimal-staff-subject");
        assert_eq!(claims["casework_principal"], "minimal-staff-subject");
        assert!(
            claims.get("registry_actor_kind").is_none(),
            "exchanging client actor kind must not leak: {claims}"
        );
    }

    #[test]
    fn token_exchange_uses_declared_custom_principal_claim_not_name_pattern() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut dev_plan = plan();
        dev_plan.issuer = origin.clone();
        dev_plan
            .people
            .get_mut("producer")
            .unwrap()
            .grants
            .get_mut(&Product::Casework)
            .unwrap()
            .claims = Map::from_iter([
            ("human_subject".to_owned(), json!("producer-service")),
            ("registry_actor_kind".to_owned(), json!("service")),
            ("sponsor_principal".to_owned(), json!("org-sponsor")),
        ]);
        dev_plan
            .people
            .get_mut("context-reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .claims = Map::from_iter([
            ("actor_handle".to_owned(), json!("service-handle")),
            ("registry_actor_kind".to_owned(), json!("service")),
            ("tenant_principal".to_owned(), json!("tenant-org")),
        ]);

        let mut run_input = input(dev_plan);
        run_input.issuer_only = true;
        run_input.breg_authority.as_mut().unwrap().principal = "actor_handle".to_owned();
        run_input.casework_principals =
            BTreeMap::from([("producer".to_owned(), "human_subject".to_owned())]);
        let input = Arc::new(run_input);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let now = clock().unwrap();
        let run_expires = now + 3600;
        let server = DevelopmentIssuerServer::start(
            listener,
            root.path(),
            input.clone(),
            issuer.clone(),
            run_expires,
        )
        .unwrap();

        let issuer_key_text = std::fs::read_to_string(root.path().join("issuer-key")).unwrap();
        let issuer_signer =
            LocalJwkSigner::new(PrivateJwk::parse(&issuer_key_text).unwrap()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client();

        let sign_assertion = |client_id: &str| -> String {
            let key_path = PathBuf::from(
                server.clients_report[client_id]["key_file"]
                    .as_str()
                    .unwrap(),
            );
            let key_text = std::fs::read_to_string(&key_path).unwrap();
            let private = PrivateJwk::parse(&key_text).unwrap();
            let signer = LocalJwkSigner::new(private).unwrap();
            let issued = clock().unwrap();
            let claims = json!({
                "iss": client_id,
                "sub": client_id,
                "aud": server.origin,
                "iat": issued,
                "exp": issued + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            });
            runtime
                .block_on(sign_compact_jws(
                    json!({"typ": CLIENT_ASSERTION_TYP})
                        .as_object()
                        .unwrap()
                        .clone(),
                    &serde_json::to_vec(&claims).unwrap(),
                    &signer,
                ))
                .unwrap()
        };
        let sign_subject = |claims: Value| -> String {
            runtime
                .block_on(sign_compact_jws(
                    json!({"typ": "at+jwt"}).as_object().unwrap().clone(),
                    &serde_json::to_vec(&claims).unwrap(),
                    &issuer_signer,
                ))
                .unwrap()
        };
        let decode_payload = |jwt: &str| -> Value {
            let payload = jwt.split('.').nth(1).unwrap();
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
        };
        let exchange =
            |client_id: &str, resource: &str, scope: &str, subject_token: &str| -> Value {
                let assertion = sign_assertion(client_id);
                let response = runtime
                    .block_on(
                        client
                            .post(&server.token_endpoint)
                            .form(&[
                                ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                                ("client_id", client_id),
                                ("client_assertion_type", ASSERTION_TYPE),
                                ("client_assertion", assertion.as_str()),
                                ("subject_token", subject_token),
                                ("subject_token_type", ACCESS_TOKEN_TYPE),
                                ("resource", resource),
                                ("scope", scope),
                            ])
                            .send(),
                    )
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let body: Value = runtime.block_on(response.json()).unwrap();
                decode_payload(body["access_token"].as_str().unwrap())
            };

        // 1. Custom Casework principalClaim (human_subject) carries the subject's value, not the client's,
        //    preserves non-identity *_principal grant claims, and ignores undeclared *_principal subject claims.
        let staff_subject = sign_subject(json!({
            "iss": server.origin,
            "aud": "urn:dev:casework",
            "sub": "staff-subject",
            "human_subject": "staff-human",
            "other_principal": "undeclared-subject-claim",
            "registry_actor_kind": "human",
            "iat": now,
            "exp": now + 300,
        }));
        let claims = exchange(
            "review-producer-client",
            "urn:dev:casework",
            "casework:review:produce",
            &staff_subject,
        );
        assert_eq!(claims["sub"], "staff-subject");
        assert_eq!(claims["human_subject"], "staff-human");
        assert_eq!(claims["registry_actor_kind"], "human");
        assert_eq!(claims["sponsor_principal"], "org-sponsor");
        assert!(claims.get("other_principal").is_none(), "{claims}");

        // 2. When the subject token omits the custom principal claim, it defaults to sub, not the client's value.
        let minimal_subject = sign_subject(json!({
            "iss": server.origin,
            "aud": "urn:dev:casework",
            "sub": "minimal-staff-subject",
            "iat": now,
            "exp": now + 300,
        }));
        let claims = exchange(
            "review-producer-client",
            "urn:dev:casework",
            "casework:review:produce",
            &minimal_subject,
        );
        assert_eq!(claims["sub"], "minimal-staff-subject");
        assert_eq!(claims["human_subject"], "minimal-staff-subject");
        assert!(claims.get("registry_actor_kind").is_none(), "{claims}");
        assert_eq!(claims["sponsor_principal"], "org-sponsor");

        // 3. Custom BReg principalClaim (actor_handle) behaves identically.
        let citizen_subject = sign_subject(json!({
            "iss": server.origin,
            "aud": "urn:dev:breg",
            "sub": "citizen-42",
            "actor_handle": "citizen-handle",
            "registry_actor_kind": "human",
            "iat": now,
            "exp": now + 300,
        }));
        let claims = exchange(
            "context-reader-client",
            "urn:dev:breg",
            "registry:proposal:review-status",
            &citizen_subject,
        );
        assert_eq!(claims["sub"], "citizen-42");
        assert_eq!(claims["actor_handle"], "citizen-handle");
        assert_eq!(claims["registry_actor_kind"], "human");
        assert_eq!(claims["tenant_principal"], "tenant-org");
    }

    #[test]
    fn token_exchange_refuses_foreign_audience_expired_and_wrong_typ_subject_tokens() {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut dev_plan = plan();
        dev_plan.issuer = origin.clone();
        let mut run_input = input(dev_plan);
        run_input.issuer_only = true;
        run_input.breg_authority.as_mut().unwrap().principal = "registry_principal".to_owned();
        let input = Arc::new(run_input);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let now = clock().unwrap();
        let run_expires = now + 3600;
        let server = DevelopmentIssuerServer::start(
            listener,
            root.path(),
            input.clone(),
            issuer.clone(),
            run_expires,
        )
        .unwrap();

        let key_path = PathBuf::from(
            server.clients_report["context-reader-client"]["key_file"]
                .as_str()
                .unwrap(),
        );
        let issuer_key_text = std::fs::read_to_string(root.path().join("issuer-key")).unwrap();
        let issuer_signer =
            LocalJwkSigner::new(PrivateJwk::parse(&issuer_key_text).unwrap()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client();
        let sign_assertion = || -> String {
            let key_text = std::fs::read_to_string(&key_path).unwrap();
            let private = PrivateJwk::parse(&key_text).unwrap();
            let signer = LocalJwkSigner::new(private).unwrap();
            let issued = clock().unwrap();
            let claims = json!({
                "iss": "context-reader-client",
                "sub": "context-reader-client",
                "aud": server.origin,
                "iat": issued,
                "exp": issued + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            });
            runtime
                .block_on(sign_compact_jws(
                    json!({"typ": CLIENT_ASSERTION_TYP})
                        .as_object()
                        .unwrap()
                        .clone(),
                    &serde_json::to_vec(&claims).unwrap(),
                    &signer,
                ))
                .unwrap()
        };
        let exchange = |subject_token: &str| -> (StatusCode, Value) {
            let assertion = sign_assertion();
            let resp = runtime
                .block_on(
                    client
                        .post(&server.token_endpoint)
                        .form(&[
                            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                            ("client_id", "context-reader-client"),
                            ("client_assertion_type", ASSERTION_TYPE),
                            ("client_assertion", assertion.as_str()),
                            ("subject_token", subject_token),
                            ("subject_token_type", ACCESS_TOKEN_TYPE),
                            ("resource", "urn:dev:breg"),
                            ("scope", "registry:proposal:review-status"),
                        ])
                        .send(),
                )
                .unwrap();
            let status = resp.status();
            let body: Value = runtime.block_on(resp.json()).unwrap();
            (status, body)
        };

        // 1. Foreign audience: Casework token presented by a BReg-only client.
        let foreign_aud = issuer
            .token(
                &input,
                &input.plan.people["producer"],
                Product::Casework,
                run_expires,
            )
            .unwrap();
        let (status, body) = exchange(&foreign_aud);
        assert_eq!(status, StatusCode::BAD_REQUEST, "foreign aud");
        assert_eq!(body["error"], "invalid_grant");

        // 2. Wrong typ: ID token (typ: JWT) addressed to the exchanging client.
        let wrong_typ = issuer
            .id_token(
                &server.origin,
                "context-reader-client",
                "citizen-subject-42",
                "nonce-1",
                run_expires,
            )
            .unwrap();
        let (status, body) = exchange(&wrong_typ);
        assert_eq!(status, StatusCode::BAD_REQUEST, "wrong typ");
        assert_eq!(body["error"], "invalid_grant");

        // 3. Expired subject token with valid typ and audience.
        let expired = runtime
            .block_on(sign_compact_jws(
                json!({"typ": "at+jwt"}).as_object().unwrap().clone(),
                &serde_json::to_vec(&json!({
                    "iss": server.origin,
                    "aud": "urn:dev:breg",
                    "sub": "citizen-subject-42",
                    "iat": now.saturating_sub(120),
                    "exp": now.saturating_sub(10),
                }))
                .unwrap(),
                &issuer_signer,
            ))
            .unwrap();
        let (status, body) = exchange(&expired);
        assert_eq!(status, StatusCode::BAD_REQUEST, "expired");
        assert_eq!(body["error"], "invalid_grant");

        // 4. Subject token addressed to the exchanging client itself with typ: at+jwt succeeds.
        let client_aud = runtime
            .block_on(sign_compact_jws(
                json!({"typ": "at+jwt"}).as_object().unwrap().clone(),
                &serde_json::to_vec(&json!({
                    "iss": server.origin,
                    "aud": "context-reader-client",
                    "sub": "citizen-subject-42",
                    "iat": now,
                    "exp": now + 120,
                }))
                .unwrap(),
                &issuer_signer,
            ))
            .unwrap();
        let (status, _) = exchange(&client_aud);
        assert_eq!(status, StatusCode::OK, "client aud");
    }

    #[test]
    fn spawned_server_records_error_when_listener_setup_fails() {
        // A blocking std TcpListener causes tokio::net::TcpListener::from_std to fail.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let error = SpawnedServer::start("rstack-dev-test", listener, Router::new())
            .err()
            .expect("failed listener setup must return Err before reporting ready")
            .to_string();
        assert!(
            error.contains("rstack-dev-test")
                && (error.contains("server thread panicked")
                    || error.contains("cannot adopt loopback listener")),
            "{error}"
        );
    }

    /// Casework and the Coordinator, with the Coordinator's `review`
    /// connection bound as the `coordinator` producer.
    fn coordinator_plan() -> Plan {
        let mut value = plan();
        value.products = vec![
            ProductPlan {
                id: None,
                product: Product::Casework,
                project: PathBuf::from("casework"),
                audience: "urn:dev:casework".to_owned(),
            },
            ProductPlan {
                id: None,
                product: Product::Coordinator,
                project: PathBuf::from("coordinator"),
                audience: "urn:dev:coordinator".to_owned(),
            },
        ];
        value.people = BTreeMap::from([(
            "coordinator-producer".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "coordinator-producer".to_owned(),
                display_name: None,
                client: "coordinator-review-client".to_owned(),
                grants: BTreeMap::from([(
                    Product::Casework,
                    grant("coordinator-producer", "casework:review"),
                )]),
            },
        )]);
        value.bindings = serde_json::from_value(json!({"coordinatorReviewProducer": {
            "connection": "review", "producer": "coordinator", "identity": "coordinator-producer",
            "completionDestination": "coordinator-wake",
            "runIssuerBinding": {"producer": {
                "expectedIssuer": "https://identity.example.test/producer",
                "expectedProfile": "coordinator-producer",
                "expectedSubject": "coordinator-producer"
            }}
        }}))
        .unwrap();
        value
    }

    fn coordinator_origins() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("casework".to_owned(), "http://127.0.0.1:31002".to_owned()),
            (
                "coordinator".to_owned(),
                "http://127.0.0.1:31003".to_owned(),
            ),
        ])
    }

    #[test]
    fn a_coordinator_review_producer_needs_its_products_identity_and_a_closed_guard() {
        let value = coordinator_plan();
        value.bindings.validate(&value).unwrap();
        // The bound Coordinator and Casework pair may use the run issuer.
        assert!(value.paired_run_binding());
        let refused = |change: fn(&mut Plan)| {
            let mut value = coordinator_plan();
            change(&mut value);
            value.bindings.validate(&value).unwrap_err().to_string()
        };
        let error = refused(|plan| {
            plan.products
                .retain(|entry| entry.product != Product::Coordinator)
        });
        assert!(error.contains("/bindings"), "{error}");
        let error = refused(|plan| {
            plan.people
                .get_mut("coordinator-producer")
                .unwrap()
                .grants
                .clear();
        });
        assert!(
            error.contains("/bindings/coordinatorReviewProducer/identity"),
            "{error}"
        );
        // The schema has no initiator member for this binding.
        let widened = serde_json::from_value::<Bindings>(json!({"coordinatorReviewProducer": {
            "connection": "review", "producer": "coordinator", "identity": "coordinator-producer",
            "completionDestination": "coordinator-wake",
            "runIssuerBinding": {
                "producer": {
                    "expectedIssuer": "https://identity.example.test/producer",
                    "expectedProfile": "coordinator-producer",
                    "expectedSubject": "coordinator-producer"
                },
                "initiator": {"expectedIssuer": "https://identity.example.test/people", "trust": "run-test-people"}
            }
        }}));
        assert!(widened.is_err());
    }

    #[test]
    fn the_coordinator_review_producer_renders_both_sides_with_one_run_key() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let run = Arc::new(input(coordinator_plan()));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let runtime =
            RuntimeBindings::prepare(root.path(), run.clone(), issuer, &coordinator_origins())
                .unwrap();
        let endpoint = runtime.server.as_ref().unwrap().endpoint.clone();

        let mut casework = json!({});
        runtime.configure(Product::Casework, &mut casework);
        assert_eq!(
            casework["destinations"]["hooks"]["coordinator-wake"],
            json!({
                "url": "http://127.0.0.1:31003/v1/review-completions",
                "hmacSha256KeyRef": "secret:file/coordinator-review-completion-key"
            })
        );

        let mut coordinator = json!({"connections": {
            "review": {
                "type": "casework-review-producer", "baseUrl": "http://127.0.0.1:1",
                "profile": "coordinator-producer", "producer": "coordinator",
                "authorization": {"tokenEndpoint": "http://127.0.0.1:1/token", "clientId": "authored"},
                "completion": {"recipientBinding": "coordinator-v1", "hmacSha256KeyRef": "secret:file/authored"}
            },
            "other": {"type": "breg", "baseUrl": "http://127.0.0.1:2"}
        }});
        runtime.configure(Product::Coordinator, &mut coordinator);
        assert_eq!(
            coordinator["connections"]["review"],
            json!({
                "type": "casework-review-producer", "baseUrl": "http://127.0.0.1:31002",
                "profile": "coordinator-producer", "producer": "coordinator",
                "authorization": {
                    "tokenEndpoint": endpoint,
                    "clientAssertionAudience": run.plan.issuer,
                    "clientId": "coordinator-review-client",
                    "signingKeyRef": "secret:file/coordinator-review-client-key",
                    "resource": "urn:dev:casework",
                    "scopes": ["casework:review"]
                },
                "completion": {
                    "recipientBinding": "coordinator-v1",
                    "hmacSha256KeyRef": "secret:file/coordinator-review-completion-key"
                }
            })
        );
        assert_eq!(
            coordinator["connections"]["other"],
            json!({"type": "breg", "baseUrl": "http://127.0.0.1:2"})
        );

        // One owner-only key of exact random bytes signs and verifies the wake-up.
        let key = root.path().join("coordinator-review-completion-key");
        assert_eq!(std::fs::read(&key).unwrap().len(), 32);
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Without the binding, nothing is rendered for either side.
        let mut plain = coordinator_plan();
        plain.bindings = Bindings::default();
        let unbound = RuntimeBindings::prepare(
            root.path(),
            Arc::new(input(plain)),
            Arc::new(Issuer::create(root.path()).unwrap()),
            &coordinator_origins(),
        )
        .unwrap();
        let mut untouched = json!({"connections": {"review": {"baseUrl": "http://127.0.0.1:1"}}});
        unbound.configure(Product::Coordinator, &mut untouched);
        assert_eq!(
            untouched,
            json!({"connections": {"review": {"baseUrl": "http://127.0.0.1:1"}}})
        );
    }

    #[test]
    fn the_coordinator_obtains_a_producer_token_from_the_run_token_server() {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let mut run = input(coordinator_plan());
        // Casework names the subject claim for each profile it serves.
        run.casework_principals
            .insert("coordinator-producer".to_owned(), "sub".to_owned());
        let input = Arc::new(run);
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let runtime =
            RuntimeBindings::prepare(root.path(), input.clone(), issuer, &coordinator_origins())
                .unwrap();
        let mut coordinator = json!({"connections": {"review": {
            "type": "casework-review-producer", "producer": "coordinator",
            "completion": {"recipientBinding": "coordinator-v1", "hmacSha256KeyRef": "secret:file/authored"}
        }}});
        runtime.configure(Product::Coordinator, &mut coordinator);
        let authorization = &coordinator["connections"]["review"]["authorization"];
        let encoded = Zeroizing::new(
            std::fs::read(root.path().join("coordinator-review-client-key")).unwrap(),
        );
        let key = PrivateJwk::parse(std::str::from_utf8(&encoded).unwrap()).unwrap();
        // The client the Coordinator builds from its rendered authorization.
        let provider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                authorization["tokenEndpoint"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
                authorization["clientId"].as_str().unwrap(),
                key,
            )
            .with_audience(authorization["clientAssertionAudience"].as_str().unwrap())
            .with_resource(authorization["resource"].as_str().unwrap())
            .with_scopes(vec!["casework:review".to_owned()]),
        )
        .unwrap();
        let token = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(provider.bearer_token())
            .expect("the Coordinator obtains a producer token");
        let header = token.authorization_header_value();
        let compact = header.to_str().unwrap().trim_start_matches("Bearer ");
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(compact.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["sub"], "coordinator-producer");
        assert_eq!(claims["aud"], "urn:dev:casework");
        assert_eq!(claims["iss"], input.plan.issuer);
    }

    #[test]
    fn one_casework_producer_is_bound_by_at_most_one_binding() {
        let mut value = coordinator_plan();
        value.products.push(ProductPlan {
            id: None,
            product: Product::Breg,
            project: PathBuf::from("registry"),
            audience: "urn:dev:breg".to_owned(),
        });
        value.bindings.breg_review_authority = Some(BregReviewAuthority {
            id: "casework".to_owned(),
            producer: "coordinator".to_owned(),
            identity: "coordinator-producer".to_owned(),
            run_issuer_binding: None,
        });
        let error = value.bindings.validate(&value).unwrap_err().to_string();
        assert!(
            error.contains("/bindings/coordinatorReviewProducer/producer"),
            "{error}"
        );
    }

    #[test]
    fn each_start_writes_a_fresh_completion_key_that_nothing_else_carries() {
        let read = || {
            let root = tempfile::tempdir().unwrap();
            let runtime = RuntimeBindings::prepare(
                root.path(),
                Arc::new(input(coordinator_plan())),
                Arc::new(Issuer::create(root.path()).unwrap()),
                &coordinator_origins(),
            )
            .unwrap();
            let mut casework = json!({});
            runtime.configure(Product::Casework, &mut casework);
            let mut coordinator = json!({"connections": {"review": {
                "type": "casework-review-producer", "producer": "coordinator",
                "completion": {"recipientBinding": "coordinator-v1", "hmacSha256KeyRef": "secret:file/authored"}
            }}});
            runtime.configure(Product::Coordinator, &mut coordinator);
            let key = std::fs::read(root.path().join(COORDINATOR_COMPLETION_KEY)).unwrap();
            // Only the key file holds the key: no other run file and no rendered
            // configuration carries its bytes in any common encoding.
            use base64::Engine as _;
            let encodings = [
                key.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
                base64::engine::general_purpose::STANDARD.encode(&key),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&key),
            ];
            for rendered in [casework.to_string(), coordinator.to_string()] {
                for encoded in &encodings {
                    assert!(!rendered.contains(encoded.as_str()));
                }
            }
            for entry in std::fs::read_dir(root.path()).unwrap() {
                let path = entry.unwrap().path();
                if path.file_name().unwrap() == COORDINATOR_COMPLETION_KEY || !path.is_file() {
                    continue;
                }
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes
                        .windows(key.len())
                        .any(|window| window == key.as_slice()),
                    "{}",
                    path.display()
                );
                let text = String::from_utf8_lossy(&bytes);
                for encoded in &encodings {
                    assert!(!text.contains(encoded.as_str()), "{}", path.display());
                }
            }
            key
        };
        assert_ne!(read(), read());
    }

    #[test]
    fn the_completion_route_matches_the_review_protocol() {
        let protocol = include_str!("../../registry-review-protocol/src/lib.rs");
        assert!(
            protocol.contains(&format!(
                "pub const REVIEW_COMPLETIONS_PATH: &str = \"{REVIEW_COMPLETIONS_PATH}\";"
            )),
            "the review protocol moved its completion route"
        );
    }

    /// BReg and the Coordinator, with the Coordinator's `registry` BReg
    /// connection bound to the `coordinator-service` test person.
    fn coordinator_breg_plan() -> Plan {
        let mut value = plan();
        value.products = vec![
            ProductPlan {
                id: None,
                product: Product::Breg,
                project: PathBuf::from("registry"),
                audience: "urn:dev:breg".to_owned(),
            },
            ProductPlan {
                id: None,
                product: Product::Coordinator,
                project: PathBuf::from("coordinator"),
                audience: "urn:dev:coordinator".to_owned(),
            },
        ];
        value.people = BTreeMap::from([(
            "coordinator-service".to_owned(),
            TestPerson {
                email_verified: None,
                client_credentials: false,
                project_grants: Default::default(),
                subject: "coordinator-service".to_owned(),
                display_name: None,
                client: "coordinator-breg-client".to_owned(),
                grants: BTreeMap::from([(
                    Product::Breg,
                    grant("permit-coordinator", "registry:actions:invoke"),
                )]),
            },
        )]);
        value.bindings = serde_json::from_value(json!({"coordinatorBregClient": {
            "connection": "registry", "identity": "coordinator-service"
        }}))
        .unwrap();
        value
    }

    fn coordinator_breg_origins() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("breg".to_owned(), "http://127.0.0.1:31001".to_owned()),
            (
                "coordinator".to_owned(),
                "http://127.0.0.1:31003".to_owned(),
            ),
        ])
    }

    #[test]
    fn a_coordinator_breg_client_needs_its_products_and_a_breg_identity() {
        let value = coordinator_breg_plan();
        value.bindings.validate(&value).unwrap();
        let refused = |change: fn(&mut Plan)| {
            let mut value = coordinator_breg_plan();
            change(&mut value);
            value.bindings.validate(&value).unwrap_err().to_string()
        };
        let error = refused(|plan| plan.products.retain(|entry| entry.product != Product::Breg));
        assert!(error.contains("/bindings"), "{error}");
        let error = refused(|plan| {
            plan.people
                .get_mut("coordinator-service")
                .unwrap()
                .grants
                .clear();
        });
        assert!(
            error.contains("/bindings/coordinatorBregClient/identity"),
            "{error}"
        );
        let error = refused(|plan| {
            plan.bindings
                .coordinator_breg_client
                .as_mut()
                .unwrap()
                .connection = "Registry".to_owned();
        });
        assert!(
            error.contains("/bindings/coordinatorBregClient/connection"),
            "{error}"
        );
        // dev.yaml has no member that adds a profile or scope.
        let widened = serde_json::from_value::<Bindings>(json!({"coordinatorBregClient": {
            "connection": "registry", "identity": "coordinator-service",
            "scopes": ["registry:records:write"]
        }}));
        assert!(widened.is_err());
    }

    #[test]
    fn evidence_source_requires_one_project_and_a_dedicated_service_client() {
        let binding = || {
            serde_json::from_value::<Bindings>(json!({"evidenceSource": {
                "connection": "registry", "identity": "context-reader"
            }}))
            .unwrap()
        };
        let mut plan = plan();
        plan.bindings = binding();
        plan.products.push(ProductPlan {
            id: None,
            product: Product::Evidence,
            project: PathBuf::from("evidence"),
            audience: "urn:dev:evidence".to_owned(),
        });
        let person = plan.people.get_mut("context-reader").unwrap();
        let grant = person.grants.get_mut(&Product::Breg).unwrap();
        grant.scopes = vec!["registry:evidence:lookup".to_owned()];
        grant
            .claims
            .insert("registry_actor_kind".to_owned(), json!("service"));
        plan.bindings.validate(&plan).unwrap();

        let client = plan.people["context-reader"].client.clone();
        let other = plan.people.get_mut("producer").unwrap();
        let original = std::mem::replace(&mut other.client, client);
        assert!(plan
            .bindings
            .validate(&plan)
            .unwrap_err()
            .to_string()
            .contains("client"));
        plan.people.get_mut("producer").unwrap().client = original;
        let identity = &mut plan.bindings.evidence_source.as_mut().unwrap().identity;
        *identity = "absent".to_owned();
        assert!(plan
            .bindings
            .validate(&plan)
            .unwrap_err()
            .to_string()
            .contains("/bindings/evidenceSource/identity"));
        plan.bindings = binding();
        plan.products.push(ProductPlan {
            id: Some(registry_platform_yaml::LocalId::new("second").unwrap()),
            product: Product::Evidence,
            project: PathBuf::from("second-evidence"),
            audience: "urn:dev:second-evidence".to_owned(),
        });
        assert!(plan
            .bindings
            .validate(&plan)
            .unwrap_err()
            .to_string()
            .contains("exactly one Evidence"));
    }

    #[test]
    fn evidence_source_renders_only_its_named_oauth_connection() {
        let mut plan = plan();
        plan.bindings = serde_json::from_value(json!({"evidenceSource": {
            "connection": "registry", "identity": "context-reader"
        }}))
        .unwrap();
        let grant = plan
            .people
            .get_mut("context-reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap();
        grant.scopes = vec!["registry:evidence:lookup".to_owned()];
        let mut target = json!({"connections": {
            "other": {"endpoints": {}},
            "registry": {"endpoints": {"lookup": {
                "origin": "https://authored.example.test",
                "authentication": {"type": "oauth2-private-key-jwt", "maximumCacheSeconds": 60,
                    "audience": "urn:elsewhere"}
            }}}
        }});
        let original = target.clone();
        render_evidence_for_check(
            &plan.bindings,
            &plan.issuer,
            "urn:dev:breg",
            "registry:evidence:lookup",
            &mut target,
        )
        .unwrap();
        let endpoint = &target["connections"]["registry"]["endpoints"]["lookup"];
        assert_eq!(endpoint["origin"], CHECK_ORIGIN);
        assert_eq!(
            endpoint["authentication"]["tokenEndpoint"],
            CHECK_TOKEN_ENDPOINT
        );
        assert_eq!(
            endpoint["authentication"]["scope"],
            "registry:evidence:lookup"
        );
        assert!(endpoint["authentication"].get("audience").is_none());
        assert_eq!(
            target["connections"]["other"],
            original["connections"]["other"]
        );
        target["connections"]["registry"]["endpoints"]["lookup"]["authentication"]["type"] =
            json!("static-bearer");
        assert!(render_evidence_for_check(
            &plan.bindings,
            &plan.issuer,
            "urn:dev:breg",
            "registry:evidence:lookup",
            &mut target
        )
        .unwrap_err()
        .to_string()
        .contains("--authentication oauth2-private-key-jwt"));
        target["connections"]
            .as_object_mut()
            .unwrap()
            .remove("registry");
        assert!(render_evidence_for_check(
            &plan.bindings,
            &plan.issuer,
            "urn:dev:breg",
            "registry:evidence:lookup",
            &mut target
        )
        .is_err());
    }

    #[test]
    fn the_coordinator_breg_client_takes_profile_and_scopes_from_the_grant_only() {
        let root = tempfile::tempdir().unwrap();
        let run = Arc::new(input(coordinator_breg_plan()));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let runtime = RuntimeBindings::prepare(
            root.path(),
            run.clone(),
            issuer,
            &coordinator_breg_origins(),
        )
        .unwrap();
        let endpoint = runtime.server.as_ref().unwrap().endpoint.clone();
        let mut coordinator = json!({"connections": {
            "registry": {
                "type": "breg", "baseUrl": "http://127.0.0.1:1", "profile": "authored-profile",
                "authorization": {"tokenEndpoint": "http://127.0.0.1:1/token", "clientId": "authored",
                    "scopes": ["registry:records:write"], "resource": "urn:elsewhere",
                    // Members the binding never writes must not survive either.
                    "taskAuthority": {"issuer": "https://casework.example"},
                    "authoredOnly": "authored-value"}
            },
            "notices": {"type": "messaging", "baseUrl": "http://127.0.0.1:2"}
        }});
        runtime.configure(Product::Coordinator, &mut coordinator);
        assert_eq!(
            coordinator["connections"]["registry"],
            json!({
                "type": "breg", "baseUrl": "http://127.0.0.1:31001",
                "profile": "permit-coordinator",
                "authorization": {
                    "tokenEndpoint": endpoint,
                    "clientAssertionAudience": run.plan.issuer,
                    "clientId": "coordinator-breg-client",
                    "signingKeyRef": "secret:file/coordinator-breg-client-key",
                    "resource": "urn:dev:breg",
                    "scopes": ["registry:actions:invoke"]
                }
            })
        );
        assert_eq!(
            coordinator["connections"]["notices"],
            json!({"type": "messaging", "baseUrl": "http://127.0.0.1:2"})
        );
    }

    /// A live run is bound to the token endpoint of its connections.
    #[test]
    fn a_kept_project_with_a_coordinator_keeps_its_token_endpoint() {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("development-project-a");
        super::super::private_directory(&state).unwrap();
        let prepare = |run: &str| {
            let root = scratch.path().join(run);
            super::super::private_directory(&root).unwrap();
            let mut input = input(coordinator_breg_plan());
            input.project_key = Some("a".to_owned());
            RuntimeBindings::prepare(
                &root,
                Arc::new(input),
                Arc::new(Issuer::create(&root).unwrap()),
                &coordinator_breg_origins(),
            )
        };
        let endpoint =
            |runtime: &RuntimeBindings| runtime.server.as_ref().unwrap().endpoint.clone();

        let first = prepare("first").unwrap();
        let kept = endpoint(&first);
        let refused = prepare("beside").err().unwrap();
        assert!(super::super::is_operational(&refused));
        let refused = format!("{refused:#}");
        let port = std::fs::read_to_string(state.join("client-credentials-port")).unwrap();
        for part in [port.as_str(), "Free the port", "--clean"] {
            assert!(refused.contains(part), "{refused}");
        }
        drop(first);
        // Every attempt is a run with its own directory.
        let mut attempt = 0;
        let restarted = super::super::products::rebind(|| {
            attempt += 1;
            prepare(&format!("restarted-{attempt}"))
        });
        assert_eq!(endpoint(&restarted), kept);
    }

    #[test]
    fn the_coordinator_obtains_a_breg_token_for_its_bound_identity() {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let run = Arc::new(input(coordinator_breg_plan()));
        let issuer = Arc::new(Issuer::create(root.path()).unwrap());
        let runtime = RuntimeBindings::prepare(
            root.path(),
            run.clone(),
            issuer,
            &coordinator_breg_origins(),
        )
        .unwrap();
        let mut coordinator = json!({"connections": {"registry": {"type": "breg"}}});
        runtime.configure(Product::Coordinator, &mut coordinator);
        let authorization = &coordinator["connections"]["registry"]["authorization"];
        let encoded =
            Zeroizing::new(std::fs::read(root.path().join("coordinator-breg-client-key")).unwrap());
        let key = PrivateJwk::parse(std::str::from_utf8(&encoded).unwrap()).unwrap();
        let provider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                authorization["tokenEndpoint"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
                authorization["clientId"].as_str().unwrap(),
                key,
            )
            .with_audience(authorization["clientAssertionAudience"].as_str().unwrap())
            .with_resource(authorization["resource"].as_str().unwrap())
            .with_scopes(vec!["registry:actions:invoke".to_owned()]),
        )
        .unwrap();
        let runtime_tokens = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let token = runtime_tokens
            .block_on(provider.bearer_token())
            .expect("the Coordinator obtains a BReg token");
        let header = token.authorization_header_value();
        let compact = header.to_str().unwrap().trim_start_matches("Bearer ");
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(compact.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["sub"], "coordinator-service");
        assert_eq!(claims["aud"], "urn:dev:breg");
        // A scope the grant does not hold is refused.
        let encoded =
            Zeroizing::new(std::fs::read(root.path().join("coordinator-breg-client-key")).unwrap());
        let key = PrivateJwk::parse(std::str::from_utf8(&encoded).unwrap()).unwrap();
        let wider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                authorization["tokenEndpoint"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
                authorization["clientId"].as_str().unwrap(),
                key,
            )
            .with_audience(authorization["clientAssertionAudience"].as_str().unwrap())
            .with_resource(authorization["resource"].as_str().unwrap())
            .with_scopes(vec!["registry:records:write".to_owned()]),
        )
        .unwrap();
        assert!(runtime_tokens.block_on(wider.bearer_token()).is_err());
    }

    #[test]
    fn the_coordinator_breg_identity_is_a_dedicated_machine_person() {
        // Shared with the Casework context provider.
        let mut shared = coordinator_breg_plan();
        shared.products.push(ProductPlan {
            id: None,
            product: Product::Casework,
            project: PathBuf::from("casework"),
            audience: "urn:dev:casework".to_owned(),
        });
        shared.bindings.casework_context_provider = Some(CaseworkContextProvider {
            id: "registry".to_owned(),
            identity: "coordinator-service".to_owned(),
            action: "reviewed-change".to_owned(),
            deployment_ref: None,
        });
        let error = shared.bindings.validate(&shared).unwrap_err().to_string();
        assert!(
            error.contains("/bindings/coordinatorBregClient/identity"),
            "{error}"
        );
        assert!(error.contains("dedicated"), "{error}");

        // Shared with the preview actor.
        let mut previewed = coordinator_breg_plan();
        previewed.preview = Some(
            serde_json::from_value(json!({
                "actor": "coordinator-service", "page": "/", "breg": {}
            }))
            .unwrap(),
        );
        let error = previewed
            .bindings
            .validate(&previewed)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("/bindings/coordinatorBregClient/identity"),
            "{error}"
        );
    }

    const PROPOSAL_EVENT: &str = "https://id.registrystack.org/contracts/breg/proposal-event/v1";

    fn record_hook(destination: &str, event: &str) -> Value {
        json!({"destinationId": destination, "owner": {"type": "record-type", "recordType": "licence", "trigger": "created"},
            "eventId": event, "dataSchema": format!("urn:breg:event-schema:{event}")})
    }

    fn proposal_hook(destination: &str, transitions: &[&str]) -> Value {
        json!({"destinationId": destination, "owner": {"type": "proposal-action", "action": "apply"},
            "eventId": format!("{destination}-hook"), "dataSchema": PROPOSAL_EVENT, "transitions": transitions})
    }

    fn workflow(triggers: Value) -> Value {
        json!({"project": {"id": "notices"}, "workflow": {"eventTriggers": triggers}})
    }

    fn trigger(event: &str, schema: &str) -> Value {
        json!({"source": "registry", "eventType": event, "dataSchema": schema})
    }

    fn plan_triggers(deliveries: &[Value], workflow: &Value) -> Result<BregEventTriggers> {
        BregEventTriggers::plan(
            deliveries,
            workflow,
            &BTreeSet::new(),
            "http://127.0.0.1:31006",
            "urn:registrystack:registry:licences:instance:dev",
            "breg",
        )
    }

    #[test]
    fn a_record_hook_and_a_proposal_transition_each_bind_their_trigger() {
        let triggers = plan_triggers(
            &[
                record_hook("licence-events", "licence-created-v1"),
                proposal_hook("applications", &["submitted"]),
            ],
            &workflow(json!({
                "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1"),
                "application-submitted": trigger("proposal.submitted", PROPOSAL_EVENT),
            })),
        )
        .unwrap();
        assert_eq!(
            triggers.url("licence-events"),
            Some("http://127.0.0.1:31006/v1/events/notices/licence-created".to_owned())
        );
        assert_eq!(
            triggers.url("applications"),
            Some("http://127.0.0.1:31006/v1/events/notices/application-submitted".to_owned())
        );
        let mut config = json!({});
        triggers.configure_coordinator(&mut config);
        assert_eq!(
            config["eventSources"],
            json!({"registry": {
                "source": "urn:registrystack:registry:licences:instance:dev",
                "triggers": {"notices": {
                    "application-submitted": {"hmacSha256KeyRef": "secret:file/breg-hook-applications"},
                    "licence-created": {"hmacSha256KeyRef": "secret:file/breg-hook-licence-events"},
                }},
            }})
        );
    }

    #[test]
    fn unmatched_hooks_stay_captured_and_unmatched_triggers_are_reported_unbound() {
        let triggers = plan_triggers(
            &[
                record_hook("licence-events", "licence-created-v1"),
                // Sends every transition, so it matches no single trigger.
                proposal_hook("audit", &["submitted", "applied"]),
                json!({"destinationId": "releases", "owner": {"type": "statistical-dataset", "dataset": "counts"},
                    "eventId": "release-v1", "dataSchema": "https://id.registrystack.org/contracts/breg/statistical-release-event/v1"}),
            ],
            &workflow(json!({
                "application-submitted": trigger("proposal.submitted", PROPOSAL_EVENT),
                "release": trigger("release-v1", "https://id.registrystack.org/contracts/breg/statistical-release-event/v1"),
            })),
        )
        .unwrap();
        for destination in ["licence-events", "audit", "releases"] {
            assert_eq!(triggers.url(destination), None, "{destination}");
        }
        // Coordinator needs a key for every trigger: each unbound trigger gets
        // its own, which no sender holds, under a source no producer stamps.
        let mut config = json!({});
        triggers.configure_coordinator(&mut config);
        assert_eq!(
            config,
            json!({"eventSources": {"registry": {
                "source": "urn:registrystack:rstack-dev:unbound:registry",
                "triggers": {"notices": {
                    "application-submitted": {"hmacSha256KeyRef": "secret:file/coordinator-trigger-application-submitted"},
                    "release": {"hmacSha256KeyRef": "secret:file/coordinator-trigger-release"},
                }},
            }}})
        );
        assert_eq!(
            triggers.unbound_key_files().collect::<Vec<_>>(),
            [
                "coordinator-trigger-application-submitted",
                "coordinator-trigger-release"
            ]
        );
        assert_eq!(
            triggers.report(Some("http://127.0.0.1:40000")),
            json!({
                "destinations": {
                    "audit": {"captured": "http://127.0.0.1:40000/received"},
                    "licence-events": {"captured": "http://127.0.0.1:40000/received"},
                    "releases": {"captured": "http://127.0.0.1:40000/received"},
                },
                "unboundTriggers": ["notices/application-submitted", "notices/release"],
                "nearMisses": {"notices/application-submitted": [{"destination": "audit", "reason":
                    "BReg hook audit-hook on destination audit sends proposal.applied, proposal.submitted. Declare only the submitted transition on it, or give a hook with that transition alone its own destination."}]},
            })
        );
    }

    #[test]
    fn same_type_proposal_hooks_bind_the_destination_the_trigger_is_named_after() {
        let deliveries = [
            proposal_hook("renewals", &["submitted"]),
            proposal_hook("applications", &["submitted"]),
        ];
        let triggers = plan_triggers(
            &deliveries,
            &workflow(json!({"applications": trigger("proposal.submitted", PROPOSAL_EVENT)})),
        )
        .unwrap();
        assert!(triggers.url("applications").is_some());
        assert_eq!(triggers.url("renewals"), None);

        let error = plan_triggers(
            &deliveries,
            &workflow(json!({"submitted": trigger("proposal.submitted", PROPOSAL_EVENT)})),
        )
        .err()
        .expect("two same-type destinations and no named one are ambiguous")
        .to_string();
        assert!(
            error.contains(
                "notices/submitted matches the BReg hook destinations applications, renewals"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_destination_matching_two_triggers_is_refused_naming_both() {
        let error = plan_triggers(
            &[proposal_hook("applications", &["submitted"])],
            &workflow(json!({
                "first": trigger("proposal.submitted", PROPOSAL_EVENT),
                "second": trigger("proposal.submitted", PROPOSAL_EVENT),
            })),
        )
        .err()
        .expect("one destination cannot feed two triggers")
        .to_string();
        assert!(
            error.contains(
                "applications matches the Coordinator event triggers notices/first, notices/second"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_destination_sending_two_record_events_is_a_near_miss_for_each_trigger() {
        let triggers = plan_triggers(
            &[
                record_hook("notifications", "licence-created-v1"),
                record_hook("notifications", "licence-revoked-v1"),
            ],
            &workflow(json!({
                "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1"),
                "licence-revoked": trigger("licence-revoked-v1", "urn:breg:event-schema:licence-revoked-v1"),
            })),
        )
        .unwrap();
        assert_eq!(triggers.url("notifications"), None);
        let report = triggers.report(None);
        assert_eq!(
            report["unboundTriggers"],
            json!(["notices/licence-created", "notices/licence-revoked"])
        );
        assert_eq!(
            report["nearMisses"],
            json!({
                "notices/licence-created": [{"destination": "notifications", "reason":
                    "BReg hook destination notifications also sends licence-revoked-v1. Give hook licence-created-v1 its own destination."}],
                "notices/licence-revoked": [{"destination": "notifications", "reason":
                    "BReg hook destination notifications also sends licence-created-v1. Give hook licence-revoked-v1 its own destination."}],
            })
        );
    }

    #[test]
    fn a_proposal_hook_sending_several_transitions_is_a_near_miss() {
        // BReg lists every transition for a Proposal hook that declares none,
        // so both shapes reach rstack dev as several transitions.
        for transitions in [
            &["submitted", "applied"][..],
            &[
                "started",
                "edited",
                "submitted",
                "cancelled",
                "applied",
                "rejected",
            ],
        ] {
            let triggers = plan_triggers(
                &[proposal_hook("applications", transitions)],
                &workflow(json!({"submitted": trigger("proposal.submitted", PROPOSAL_EVENT)})),
            )
            .unwrap();
            assert_eq!(triggers.url("applications"), None);
            let mut sent: Vec<String> = transitions
                .iter()
                .map(|transition| format!("proposal.{transition}"))
                .collect();
            sent.sort();
            assert_eq!(
                triggers.report(None)["nearMisses"],
                json!({"notices/submitted": [{"destination": "applications", "reason": format!(
                    "BReg hook applications-hook on destination applications sends {}. Declare only the submitted transition on it, or give a hook with that transition alone its own destination.",
                    sent.join(", ")
                )}]}),
                "{transitions:?}"
            );
        }
    }

    #[test]
    fn a_hook_sending_the_event_under_another_data_schema_is_a_near_miss() {
        // The data schema of a Record hook carries its projection fingerprint,
        // so an edited projection changes it.
        let triggers = plan_triggers(
            &[record_hook("licence-events", "licence-created-v1")],
            &workflow(json!({
                "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1:sha256:old"),
            })),
        )
        .unwrap();
        assert_eq!(triggers.url("licence-events"), None);
        assert_eq!(
            triggers.report(None)["nearMisses"],
            json!({"notices/licence-created": [{"destination": "licence-events", "reason":
                "The trigger expects data schema urn:breg:event-schema:licence-created-v1:sha256:old, and hook licence-created-v1 on destination licence-events sends urn:breg:event-schema:licence-created-v1. Set the trigger's dataSchema to the one the hook sends."}]})
        );
    }

    #[test]
    fn check_keys_use_the_provider_the_authored_runtime_enables() {
        let workflow = workflow(json!({
            "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1"),
        }));
        // An empty eventSources key is filled in place, never declared twice.
        let text = "secretProviders:\n  environment: {}\neventSources:\n";
        let runtime = json!({"secretProviders": {"environment": {}}, "eventSources": null});
        let staged = check_runtime_text(text, &runtime, &workflow)
            .unwrap()
            .expect("the trigger has no key entry");
        assert_eq!(staged.matches("eventSources:").count(), 1, "{staged}");
        assert!(
            staged.contains("hmacSha256KeyRef: secret:env/COORDINATOR_TRIGGER_LICENCE_CREATED"),
            "{staged}"
        );
        assert!(
            staged.contains("source: urn:registrystack:rstack-dev:check:registry"),
            "{staged}"
        );

        let keyed = json!({"secretProviders": {"environment": {}}, "eventSources": {"registry": {
            "source": "urn:example:registry",
            "triggers": {"notices": {"licence-created": {"hmacSha256KeyRef": "secret:env/KEY"}}},
        }}});
        assert_eq!(check_runtime_text("", &keyed, &workflow).unwrap(), None);
    }

    #[test]
    fn the_staged_check_text_stays_readable_whatever_yaml_style_the_author_uses() {
        let workflow = workflow(json!({
            "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1"),
        }));
        let runtime = json!({"secretProviders": {"environment": {}}, "namespace": "notices"});
        for (style, text, kept) in [
            (
                "block",
                "secretProviders:\n  environment: {}\nnamespace: notices\n",
                true,
            ),
            (
                "no final newline",
                "secretProviders:\n  environment: {}\nnamespace: notices",
                true,
            ),
            (
                "flow",
                "{\"secretProviders\": {\"environment\": {}}, \"namespace\": \"notices\"}\n",
                false,
            ),
            (
                "document end",
                "secretProviders:\n  environment: {}\nnamespace: notices\n...\n",
                false,
            ),
            (
                "indented",
                "  secretProviders:\n    environment: {}\n  namespace: notices\n",
                false,
            ),
        ] {
            let staged = check_runtime_text(text, &runtime, &workflow)
                .unwrap()
                .expect("the trigger has no key entry");
            let read = registry_platform_yaml::Reader::new("runtime.yaml")
                .scan(staged.as_bytes())
                .unwrap_or_else(|error| panic!("{style}: {error}\n{staged}"))
                .expect("a document")
                .to_json_value();
            assert_eq!(read["namespace"], "notices", "{style}");
            assert_eq!(
                read["eventSources"]["registry"]["triggers"]["notices"]["licence-created"]
                    ["hmacSha256KeyRef"],
                "secret:env/COORDINATOR_TRIGGER_LICENCE_CREATED",
                "{style}"
            );
            assert_eq!(staged.starts_with(text), kept, "{style}\n{staged}");
        }
    }

    #[test]
    fn bound_triggers_naming_different_sources_are_refused() {
        let mut second = trigger("proposal.submitted", PROPOSAL_EVENT);
        second["source"] = json!("licensing");
        let error = plan_triggers(
            &[
                record_hook("licence-events", "licence-created-v1"),
                proposal_hook("applications", &["submitted"]),
            ],
            &workflow(json!({
                "licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1"),
                "applications": second,
            })),
        )
        .err()
        .expect("one BReg stamps one source")
        .to_string();
        assert!(
            error.contains(
                "The Coordinator event triggers applications, licence-created receive the run's BReg events under different sources (licensing, registry). Name one source for them."
            ),
            "{error}"
        );
    }

    #[test]
    fn external_hooks_keep_the_destinations_they_name() {
        let triggers = BregEventTriggers::plan(
            &[record_hook("licence-events", "licence-created-v1")],
            &workflow(json!({"licence-created": trigger("licence-created-v1", "urn:breg:event-schema:licence-created-v1")})),
            &BTreeSet::from(["licence-events".to_owned()]),
            "http://127.0.0.1:31006",
            "urn:registrystack:registry:licences:instance:dev",
            "breg",
        )
        .unwrap();
        assert_eq!(triggers.url("licence-events"), None);
        assert_eq!(
            triggers.report(None),
            json!({"destinations": {}, "unboundTriggers": ["notices/licence-created"], "nearMisses": {}})
        );
    }

    #[test]
    fn the_coordinator_breg_client_needs_the_run_key_set() {
        let mut external = coordinator_breg_plan();
        external.issuer = "http://127.0.0.1:41000".to_owned();
        external.external_jwks_uri = Some("http://127.0.0.1:41000/keys".to_owned());
        let error = external
            .bindings
            .validate(&external)
            .unwrap_err()
            .to_string();
        assert!(error.contains("/bindings/coordinatorBregClient"), "{error}");
        assert!(error.contains("externalJwksUri"), "{error}");
    }
}
