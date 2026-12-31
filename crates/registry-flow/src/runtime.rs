// SPDX-License-Identifier: Apache-2.0
//! Operator entry point for a single institution and ledger.

use crate::*;
use jsonwebtoken::Algorithm;
use registry_platform_audit::{
    AuditDestination, AuditEntry, AuditKeyHasher, AuditProfile, AuditWriter, FileDestination,
};
use registry_platform_config as cfg;
use registry_platform_oidc::{
    call_context::CallContextVerifier, parse_static_jwks, DeclaredKinds, JwksFetcher,
    JwksFetcherConfig, TokenVerifier, TokenVerifierConfig,
};
use registry_platform_posture::{declared, DeclaredPosture, Posture};
use registry_platform_yaml::{BoundedU32, Diagnostic, ExternalId, LocalId, Source};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

mod rules;
use rules::Problem;
pub use rules::{check, check_roles};

pub const ENVELOPE: cfg::RuntimeEnvelope = cfg::RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/flow/runtime/v1alpha1",
    kind: "FlowRuntimeConfig",
};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RuntimeConfig {
    secret_providers: cfg::SecretProvidersConfig,
    database: cfg::DatabaseConfig,
    database_id: LocalId,
    institution: LocalId,
    package: cfg::PackageConfig,
    service: PathBuf,
    listener: cfg::PrivateListenerConfig,
    authentication: AuthenticationConfig,
    clients: BTreeMap<ExternalId, ClientAccess>,
    audit: cfg::AuditKeyConfig,
    audit_file: PathBuf,
    sweep_seconds: BoundedU32<1, 3600>,
    maximum_delay_seconds: BoundedU32<1, 86400>,
    retention: Retention,
}

/// The one issuer of the services' tokens, the keys that let Flow verify what
/// Session says about the person behind a call, and what the operator declares
/// about the kind of the callers.
/// Only a service may call. A token states its kind in the claim
/// `registry_actor_kind`, or the operator declares it here.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuthenticationConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    oidc: cfg::OidcIssuerConfig,
    /// Verify Session's signed call context when present. If omitted, ignore
    /// `Txn-Token`, and no start names a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    call_context: Option<cfg::CallContextVerifierConfig>,
    /// Every token from this issuer belongs to a service. If omitted, use
    /// the client declaration or the token's `registry_actor_kind` claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "cfg::Stated<cfg::IssuerActorKind>")
    )]
    actor_kind: Option<cfg::Stated<cfg::IssuerActorKind>>,
    /// Tokens from each named client belong to a service. Omit this when
    /// using `actorKind`. If both are omitted, each token must declare its kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "cfg::Stated<cfg::ClientActorKinds>")
    )]
    client_actor_kinds: Option<cfg::Stated<cfg::ClientActorKinds>>,
}

impl RuntimeConfig {
    pub fn package(&self) -> &cfg::PackageConfig {
        &self.package
    }

    pub fn service(&self) -> &Path {
        &self.service
    }
}

impl AuthenticationConfig {
    fn declared(&self) -> DeclaredKinds {
        match (&self.actor_kind, &self.client_actor_kinds) {
            (Some(kind), _) => DeclaredKinds::Issuer(kind.get().0.into()),
            (None, Some(kinds)) => DeclaredKinds::Clients(
                kinds
                    .get()
                    .0
                    .iter()
                    .map(|(client, kind)| (client.to_string(), (*kind).into()))
                    .collect(),
            ),
            (None, None) => DeclaredKinds::None,
        }
    }

    /// The clients whose tokens must say themselves that they are a service.
    fn undeclared<'a>(&self, clients: &'a BTreeMap<ExternalId, ClientAccess>) -> Vec<&'a str> {
        let declared = self.client_actor_kinds.as_ref().map(|kinds| &kinds.get().0);
        clients
            .keys()
            .filter(|client| {
                self.actor_kind.is_none() && declared.is_none_or(|d| !d.contains_key(*client))
            })
            .map(ExternalId::as_str)
            .collect()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientAccess {
    /// The role of this service in the service file. Omit it only for
    /// `pageCalls`, where only the roles of the person count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    role: Option<LocalId>,
    scopes: BTreeMap<ExternalId, Permission>,
    /// Let this service start a flow for the signed-in person in a verified call context.
    #[serde(default)]
    may_name_person: bool,
    /// Session starts flows and reads cases for the people on its pages. Every
    /// call must carry the signed context of one person, who sees only their
    /// own cases. Use it only for the client of Session.
    #[serde(default)]
    page_calls: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Retention {
    pub payload_seconds: BoundedU32<60, 315360000>,
    pub history_seconds: BoundedU32<60, 315360000>,
    pub audit_seconds: BoundedU32<60, 315360000>,
    pub backup_seconds: BoundedU32<60, 315360000>,
}

impl Retention {
    pub(crate) fn check(&self, bindings: &BTreeMap<String, Binding>) -> Result<()> {
        let minimum = bindings
            .values()
            .map(|b| b.recovery_seconds)
            .max()
            .unwrap_or(0);
        if [
            self.payload_seconds,
            self.history_seconds,
            self.audit_seconds,
            self.backup_seconds,
        ]
        .into_iter()
        .any(|t| i64::from(t.get()) < minimum)
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }
}

/// Supplied by a host after checking the live provider exports, original
/// destinations and service grants. These are never taken from the package.
pub struct Providers {
    pub owner: Arc<dyn Owner>,
    pub bindings: BTreeMap<String, Binding>,
    /// Trusted capability digests keyed by provider identity.
    pub digests: BTreeMap<String, String>,
    pub hooks: BTreeMap<String, HookSource>,
    pub schedules: BTreeMap<String, crate::schedule::State>,
    pub revision: String,
}

impl Providers {
    pub fn standalone() -> Self {
        Self {
            owner: Arc::new(Standalone),
            bindings: BTreeMap::new(),
            digests: BTreeMap::new(),
            hooks: BTreeMap::new(),
            schedules: BTreeMap::new(),
            revision: "standalone-v1".into(),
        }
    }
}

pub struct Runtime {
    /// The runtime file, to name it in a refusal.
    file: PathBuf,
    loaded: cfg::LoadedRuntimeConfig<RuntimeConfig>,
    installation_posture: Option<cfg::PostureReport>,
    pub plan: Arc<InstalledPlan>,
    roles: cfg::service_roles::ServiceRoles,
    activation_priors: Vec<Arc<dyn Plan>>,
    hasher: AuditKeyHasher,
    verifier: TokenVerifier,
    call_context: Option<CallContext>,
    machines: BTreeMap<String, Machine>,
    owner: Arc<dyn Owner>,
    hooks: BTreeMap<String, HookSource>,
}

fn invalid<T>(_: T) -> Error {
    Error::Invalid
}

/// A flow that needs the person who applied is installed only where a page can
/// start it, or a service may both start it and name that person. Any other
/// start would be refused.
fn check_person<'a>(
    plan: &dyn Plan,
    triggers: impl Iterator<Item = &'a str>,
    machines: &BTreeMap<String, Machine>,
) -> Result<()> {
    for trigger in triggers.filter(|trigger| plan.needs_person(trigger)) {
        if !machines.values().any(|machine| {
            let names = if machine.page_calls {
                plan.page(trigger).is_some()
            } else {
                machine.may_name_person && plan.authorize(trigger, &machine.role).is_ok()
            };
            names && machine.scopes.values().any(|p| *p == Permission::Start)
        }) {
            return Err(Error::PersonNotAllowed);
        }
    }
    Ok(())
}

impl Runtime {
    pub fn load(path: &Path, posture: Option<&str>, providers: Providers) -> Result<Self> {
        Self::load_with_diagnostic(path, posture, providers, &mut None)
    }

    /// As [`Self::load`]. `diagnostic` keeps why the runtime file was refused
    /// for the operator CLI, outside the error that HTTP clients may also see.
    pub fn load_with_diagnostic(
        path: &Path,
        posture: Option<&str>,
        providers: Providers,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Self> {
        let (loaded, roles) = load_config(path, posture, diagnostic)?;
        let c = &loaded.config;
        c.retention.check(&providers.bindings)?;
        if providers.revision.is_empty() {
            return Err(Error::Invalid);
        }
        let Keys {
            hasher,
            callers,
            context,
        } = read_keys(&loaded).map_err(|problem| refuse(path, problem, diagnostic))?;
        let mut machines = BTreeMap::new();
        for (client, grant) in &c.clients {
            machines.insert(
                client.to_string(),
                Machine {
                    // The file check refuses every other client without a role.
                    role: grant
                        .role
                        .as_ref()
                        .map_or_else(|| crate::http::PAGE_ROLE.to_owned(), ToString::to_string),
                    scopes: grant
                        .scopes
                        .iter()
                        .map(|(scope, permission)| (scope.to_string(), *permission))
                        .collect(),
                    may_name_person: grant.may_name_person,
                    page_calls: grant.page_calls,
                },
            );
        }
        let (public, jwks) = callers;
        let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let policy = TokenVerifierConfig::access_token_profile(
            c.authentication.oidc.issuer.as_str(),
            vec![c.authentication.oidc.audience.clone()],
            vec![Algorithm::ES256, Algorithm::RS256, Algorithm::RS384],
            vec!["at+jwt".into()],
        )
        .with_allowed_clients(machines.keys().cloned().collect())
        .with_max_token_lifetime(Some(Duration::from_secs(3600)));
        let verifier = TokenVerifier::new(policy, fetcher);
        let mut trusted_keys = vec![model::digest(&decode(public.expose_secret())?)?];
        let call_context = match context {
            Some((keys, verifier)) => {
                trusted_keys.push(model::digest(&decode(keys.expose_secret())?)?);
                Some(CallContext {
                    verifier,
                    audience: c.authentication.oidc.audience.clone(),
                })
            }
            None => None,
        };
        let fingerprint = hasher
            .audit_reference_hash("deployment", "flow", "identity-index")
            .map_err(invalid)?;
        let hooks = model::digest(&serde_json::to_value(&providers.hooks)?)?;
        let mut policy: Vec<&str> = vec![
            loaded.digest_without_places.as_str(),
            providers.revision.as_str(),
            hooks.as_str(),
            fingerprint.as_str(),
        ];
        policy.extend(trusted_keys.iter().map(String::as_str));
        let policy_revision = model::identity(b"flow-access-v1", &policy);
        let plan = InstalledPlan::verify(
            &c.package.root,
            c.package.expected_digest.as_deref().ok_or(Error::Invalid)?,
            Deployment {
                institution: c.institution.to_string(),
                roles: roles.clone(),
                policy_revision,
                bindings: providers.bindings,
                providers: providers.digests,
                schedules: providers.schedules,
                event_sources: providers
                    .hooks
                    .iter()
                    .map(|(k, h)| (k.clone(), h.source.clone()))
                    .collect(),
            },
        )?;
        check_person(
            &plan,
            plan.checked().processes.keys().map(String::as_str),
            &machines,
        )?;
        Ok(Self {
            file: path.to_owned(),
            loaded,
            installation_posture: None,
            plan: Arc::new(plan),
            roles,
            activation_priors: Vec::new(),
            hasher,
            verifier,
            call_context,
            machines,
            owner: providers.owner,
            hooks: providers.hooks,
        })
    }

    pub fn posture(&self) -> Posture {
        self.loaded.posture.posture()
    }

    /// Include the installed host's transport and secret settings in the
    /// startup declaration, without disclosing operator filesystem paths.
    pub fn with_installation_posture(mut self, report: cfg::PostureReport) -> Self {
        self.installation_posture = Some(report);
        self
    }

    /// Supply the verified prior plans that the worker will use at startup.
    pub fn with_activation_priors(mut self, prior: Vec<Arc<dyn Plan>>) -> Self {
        self.activation_priors = prior;
        self
    }

    /// The roles checked during this exact installation.
    pub fn service_roles(&self) -> &cfg::service_roles::ServiceRoles {
        &self.roles
    }

    /// Connect only to this configuration's own private listener.
    pub fn caller(
        &self,
        reference: &str,
    ) -> Result<(
        crate::client::FlowClient,
        registry_platform_httputil::client::BearerToken,
    )> {
        let cfg = &self.loaded.config;
        // A bind address is not a public client URL. Never send a bearer
        // over plaintext to the private interface behind a TLS terminator.
        let mut address = cfg.listener.bind.socket_addr();
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        if !address.ip().is_loopback() {
            return Err(Error::Denied);
        }
        let resolver = cfg
            .secret_providers
            .resolver(self.loaded.development.as_ref())
            .map_err(invalid)?;
        let secret = resolver.resolve(reference).map_err(invalid)?;
        let token = registry_platform_httputil::client::BearerToken::new(
            std::str::from_utf8(secret.expose_secret()).map_err(invalid)?,
        )
        .map_err(invalid)?;
        let endpoint = format!("http://{address}").parse().map_err(invalid)?;
        Ok((
            crate::client::FlowClient::new(
                endpoint,
                registry_platform_httputil::PeerPolicy::from_posture(self.posture()),
            )?,
            token,
        ))
    }

    pub async fn database(&self, migration: bool) -> Result<Database> {
        self.database_with_diagnostic(migration, &mut None).await
    }

    /// As [`Self::database`]. `diagnostic` keeps which setting does not lead to
    /// a database, for the operator only.
    pub async fn database_with_diagnostic(
        &self,
        migration: bool,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Database> {
        let database =
            Database::load_connection(&self.file, &self.loaded, migration, diagnostic).await?;
        database
            .first_connection(migration)
            .await
            .map_err(|found| refuse(&self.file, Problem::database(migration, found), diagnostic))?;
        if !migration {
            database.verify_migrations(self.owner.migrations()).await?;
        }
        Ok(database)
    }

    /// Bind adapters before migration without reopening the runtime file or
    /// passing them the migration credential. Sessions check the ledger on use.
    pub async fn provider_database(&self, diagnostic: &mut Option<Diagnostic>) -> Result<Database> {
        Database::load_connection(&self.file, &self.loaded, false, diagnostic).await
    }

    pub fn migrations(&self) -> &'static [Migration] {
        self.owner.migrations()
    }

    pub fn capabilities(&self) -> Result<Value> {
        let p = self.plan.package();
        let mut report = json!({"posture":self.posture().as_str(),"project":p.project,"version":p.version,"packageDigest":p.package_digest,
            "bindingRevision":p.binding_revision()?,"engineVersion":ENGINE_VERSION,
            "interpreterVersion":self.plan.interpreter_version(),"operations":p.bindings.keys().collect::<Vec<_>>(),
            "eventTriggers":self.hooks.keys().collect::<Vec<_>>() });
        let plan = self.plan.checked();
        if let Some(c) = &plan.composition {
            if !self.plan.schedules.is_empty() {
                report["schedules"] = crate::schedule::report(&self.plan);
            }
            report["requirements"] = json!(c.requirements);
            report["definitions"] = json!(c.definitions);
            report["effectiveLimits"] = json!(registry_flow_core::Bounds::LIMITS);
            report["maximumDemand"] = json!(c.bounds);
            report["runDeadlineDays"] = json!(c.deadlines_days);
        }
        if plan.capability_version.is_some() {
            report["capabilityVersion"] = json!(2);
            let mut routes = json!({});
            for (id, process) in &plan.processes {
                let mut selected = json!({});
                for step in process.steps.values().filter(|s| {
                    matches!(
                        s.kind,
                        registry_flow_core::Kind::Service | registry_flow_core::Kind::User
                    )
                }) {
                    let op = plan.operation(step).ok_or(Error::Incompatible)?;
                    let binding = &p.bindings[&step.reference];
                    let (alias, _) = step.reference.split_once('.').ok_or(Error::Incompatible)?;
                    let provider = &plan.contracts[alias];
                    let mut inputs = json!({});
                    for (field, mapping) in &step.inputs {
                        inputs[field] = match mapping {
                            registry_flow_core::Mapping::From(path) => json!({"from":path}),
                            registry_flow_core::Mapping::Value(_) => json!({"constant":true}),
                        };
                    }
                    // Do not publish credentials, request data, live URLs or
                    // protected subject, condition and receipt contents.
                    selected[&step.id] = json!({"operation":step.reference,"activity":op.activity,
                        "provider":provider.provider,"providerVersion":provider.version,
                        "providerDigest":plan.provider_digests[alias],"native":op.native,
                        "profile":self.owner.access_profile(&step.reference),
                        "availability":"installed","attemptTimeoutMilliseconds":binding.attempt_timeout_milliseconds,
                        "inputBindings":inputs,"inputFields":op.inputs,"outputFields":op.outputs,
                        "origins":op.origins,"correlates":op.correlates,"requires":op.requires,
                        "evidenceSources":step.evidence_sources(),"initiatorSource":step.initiator_source(),
                        "enforcesExpiry":op.enforces_expiry,"permittedDeadlineSeconds":op.permitted_deadline_seconds,
                        "settings":op.settings,"recipient":op.recipient,"purpose":op.purpose,
                        "serviceRole":binding.role,"destination":binding.destination,
                        "inputs":op.inputs.keys().collect::<Vec<_>>(),
                        "outputs":op.outputs.keys().collect::<Vec<_>>(),
                        "statuses":op.outputs["status"].codes,"evidenceRoles":step.roles,
                        "recovery":op.recovery,"exclusiveKey":op.exclusive_key,
                        "deadlineSeconds":process.timers.get(&step.id).map(|t|t.seconds)});
                }
                routes[id] = json!({"steps":selected,"maximumWork":process.work});
            }
            report["processes"] = routes;
        }
        Ok(report)
    }

    async fn journal(&self) -> Result<AuditWriter> {
        AuditWriter::open(
            AuditDestination::File(
                FileDestination::new(&self.loaded.config.audit_file).map_err(invalid)?,
            ),
            self.posture(),
        )
        .await
        .map_err(|_may_include_audit_path| Error::Unavailable)
    }

    pub async fn activation_plan(&self, db: &Database) -> Result<(Inventory, Value)> {
        if self.posture() != db.posture() {
            return Err(Error::Incompatible);
        }
        let inventory = db
            .inspect_for(Some(self.plan.clone()), &self.activation_priors)
            .await?;
        let mut value = self.capabilities()?;
        if !self.activation_priors.is_empty() {
            let mut revisions = self
                .activation_priors
                .iter()
                .map(|p| p.package().binding_revision())
                .collect::<Result<Vec<_>>>()?;
            revisions.sort_unstable();
            value["priorBindingRevisions"] = json!(revisions);
        }
        if !inventory.incompatible.is_empty() {
            value["openRunConflict"] = json!("prior-installation-mismatch");
            value["openRunRecovery"] = json!(
                "Use the original runtimes and bindings with --prior for plan, apply and serve, or finish open runs and reconcile cancelled deliveries on the active version before retrying."
            );
        }
        if !inventory.blocked.is_empty() {
            value["blockedRunRecovery"] = json!(
                "Apply fences the listed runs and keeps their original deployments and effects. Restore the exact supported worker, prior bindings, grants and protected data before authorized reconciliation. Only an unstarted run with canCancel may be cancelled directly."
            );
        }
        value["inventory"] = json!(inventory);
        let retention = &self.loaded.config.retention;
        let package = self.plan.package();
        let unavailable = worker::execution::returns::unavailable(db, package).await?;
        if !unavailable.is_empty() {
            value["unavailableReviewReturns"] = json!({
                "runs":unavailable, "owner":"Casework",
                "remedy":"Ask Casework to verify the original return and remaining eligibility. Do not start a new review from an unverified predecessor."
            });
        }
        let checked = self.plan.checked();
        let mut returns = BTreeMap::new();
        for step in checked.processes.values().flat_map(|p| p.steps.values()) {
            if checked
                .operation(step)
                .is_some_and(worker::execution::returns::selected)
            {
                let receipt = package
                    .bindings
                    .get(&step.reference)
                    .ok_or(Error::Incompatible)?
                    .receipt_seconds;
                let mut window = json!({"owner":"Casework","evidenceSeconds":receipt,
                    "limit":"Earlier of the original Casework result expiry and Flow history retention before admission."});
                if receipt > i64::from(retention.history_seconds.get()) {
                    window["remedy"]=json!("Ask Casework and the records owner to agree on a correction window covered by both the result and approved Flow history retention before applying.");
                }
                returns.insert(&step.reference, window);
            }
        }
        if !returns.is_empty() {
            value["reviewReturns"] = json!(returns);
        }
        value["retention"] = json!({
            "payloadSeconds": retention.payload_seconds.get(),
            "historySeconds": retention.history_seconds.get(),
            "auditSeconds": retention.audit_seconds.get(),
            "backupSeconds": retention.backup_seconds.get(),
        });
        let config = &self.loaded.config;
        let undeclared = config.authentication.undeclared(&config.clients);
        if !undeclared.is_empty() {
            value["undeclaredCallers"] = json!({
                "clients": undeclared,
                "remedy": "Flow refuses their tokens unless each one carries registry_actor_kind: service. If the issuer cannot add this claim, declare the client in authentication.clientActorKinds."
            });
        }
        let page_starts = self.machines.values().any(|machine| {
            machine.page_calls && machine.scopes.values().any(|p| *p == Permission::Start)
        });
        // Only a warning, because Session may be connected later.
        let warnings: Vec<_> = checked
            .processes
            .keys()
            .filter(|flow| !page_starts && self.plan.page(flow.as_str()).is_some())
            .map(|flow| {
                format!("Nobody can start \"{flow}\" from a page yet. Add the client of flow-page-calls.yaml to the runtime file.")
            })
            .collect();
        if !warnings.is_empty() {
            value["warnings"] = json!(warnings);
        }
        value["admissionKeyRetention"] = json!("indefinite");
        value["exclusiveScope"] = json!("one-ledger");
        value["exclusiveTargets"] = json!(self.plan.exclusive_targets());
        value["openRunPolicy"] = json!("retain-original-bindings");
        value["databaseId"] = json!(self.loaded.config.database_id);
        value["planDigest"] = json!(model::digest(&value)?);
        Ok((inventory, value))
    }

    pub async fn apply(&self, db: &Database, approved: &str, operator: &str) -> Result<Value> {
        let (inventory, report) = self.activation_plan(db).await?;
        if report["planDigest"] != approved || !inventory.incompatible.is_empty() {
            return Err(Error::Conflict);
        }
        // Plan against the serving role's inventory. Only the owner may
        // append an activation, and it must lock and recheck that same ledger.
        let migration;
        let db = if self.posture() == Posture::Production {
            migration = self.database(true).await?;
            &migration
        } else {
            db
        };
        let c = &self.loaded.config;
        let actor = self
            .hasher
            .audit_reference_hash("operator", c.institution.as_str(), operator)
            .map_err(invalid)?;
        self.journal()
            .await?
            .append(AuditEntry::request(
                "registry.flow.audit/v1",
                uuid::Uuid::new_v4().to_string(),
                json!({"actor":actor,"action":"apply","approval":approved}),
            ))
            .await
            .map_err(Error::audit_unavailable)?;
        let p = self.plan.package();
        let id = db
            .activate_reviewed(
                p,
                &p.binding_revision()?,
                c.database_id.as_str(),
                inventory.active,
                &actor,
                db::upgrade::Approval {
                    expected_ledger: Some(inventory.ledger),
                    priors: &self.activation_priors,
                    blocked: &inventory.blocked,
                },
            )
            .await?;
        Ok(json!({"activation":id,"version":p.version}))
    }

    pub async fn api(self, db: Database, prior: Vec<Arc<dyn Plan>>) -> Result<Arc<Api>> {
        if self.posture() != db.posture() {
            return Err(Error::Incompatible);
        }
        let journal = self.journal().await?;
        let flow = Flow::open(
            db,
            self.loaded.config.database_id.as_str(),
            self.plan,
            prior,
            self.owner,
            journal,
            self.hasher,
        )
        .await?;
        Ok(Arc::new(Api {
            flow,
            declared: self.loaded.config.authentication.declared(),
            verifier: self.verifier,
            call_context: self.call_context,
            machines: self.machines,
            hooks: self.hooks,
        }))
    }

    /// Refuse to serve another installation than the active one, and say how
    /// to replace it. A database without an active one has nothing to compare.
    async fn check_active(&self, db: &Database, diagnostic: &mut Option<Diagnostic>) -> Result<()> {
        let own = self.plan.package().binding_revision()?;
        if db
            .active_binding_revision()
            .await?
            .is_none_or(|active| active == own)
        {
            return Ok(());
        }
        let mut problem = Diagnostic::error(
            Error::Incompatible.to_string(),
            "",
            "This is not the installation that was last applied to this database.",
            "Let open runs end or cancel them, unless plan can take them over with --prior. Then run plan and apply, and start again.",
        );
        problem.artifact = Some(ENVELOPE.kind.to_owned());
        *diagnostic = Some(problem);
        Err(Error::Incompatible)
    }

    /// `diagnostic` keeps why the installation was refused, for the operator only.
    pub async fn serve(
        mut self,
        db: Database,
        prior: Vec<Arc<dyn Plan>>,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<()> {
        // Duroxide installs a stdout logger if the application has none.
        // Keep stdout exclusively for the machine-readable shutdown report.
        use tracing_subscriber::{
            filter::LevelFilter, layer::SubscriberExt, util::SubscriberInitExt,
        };
        let limit = crate::engine::limit_log();
        let _ = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::dynamic_filter_fn(
                move |line, _| limit(line),
            ))
            .with(
                tracing_subscriber::filter::Targets::new()
                    .with_target("duroxide", LevelFilter::WARN)
                    .with_target("registry_flow", LevelFilter::WARN)
                    .with_target(cfg::logging::POSTURE_LOG_TARGET, LevelFilter::INFO)
                    .with_target(
                        registry_platform_audit::AUDIT_WRITER_LOG_TARGET,
                        LevelFilter::WARN,
                    ),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_target(false)
                    .with_current_span(false)
                    .with_span_list(false)
                    .with_writer(std::io::stderr),
            )
            .try_init();

        let installation = self.installation_posture.take();
        if installation
            .as_ref()
            .is_some_and(|report| report.posture() != self.posture())
        {
            return Err(Error::Incompatible);
        }
        let c = &self.loaded.config;
        let placement = c.listener;
        let listener = tokio::net::TcpListener::bind(placement.bind.socket_addr())
            .await
            .map_err(Error::io_unavailable)?;
        let interval = Duration::from_secs(c.sweep_seconds.get().into());
        let margin = Duration::from_secs(c.maximum_delay_seconds.get().into());
        // A rejected activation must leave just the CLI refusal on stderr.
        // Declare posture after verifying open runs and before starting workers.
        let posture = self.loaded.posture.clone();
        self.check_active(&db, diagnostic).await?;
        let owner = self.owner.clone();
        let api = self.api(db, prior).await?;
        if let Some(report) = installation {
            posture.log_startup_with_files(
                Path::new("runtime"),
                &[(&report, Path::new("installation"))],
            );
        } else {
            posture.log_startup();
        }
        let watch = async {
            owner.watch().await;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            served = api.serve_configured(listener, interval, margin, Some(placement)) => served,
            () = watch => Ok(()),
        }
    }
}

/// `problem` as startup prints it. Only the offline check prints the
/// operator's full source path.
pub fn startup_diagnostic(path: &Path, mut problem: Diagnostic) -> Diagnostic {
    let file = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    for related in &mut problem.related {
        related.file.clone_from(&file);
    }
    problem
        .source
        .get_or_insert(Source {
            file: String::new(),
            line: None,
            column: None,
        })
        .file = file;
    problem
}

/// Read the runtime file as startup does, without a secret, package or
/// service file. [`check()`] applies the product's own rules to the result.
pub fn inspect(
    path: &Path,
    posture: DeclaredPosture,
    environment: bool,
) -> cfg::RuntimeFileCheck<RuntimeConfig> {
    cfg::RuntimeConfigLoader::new(ENVELOPE, posture)
        .require_trusted_ownership()
        .check_offline(path, environment, |_| cfg::DEFAULT_STAND_IN)
}

/// Keep why the runtime file at `path` was refused, for the operator only.
fn refuse(path: &Path, problem: Problem, diagnostic: &mut Option<Diagnostic>) -> Error {
    let (error, problem) = problem.refusal();
    *diagnostic = Some(startup_diagnostic(path, problem));
    error
}

/// The runtime file names a service file or a package that cannot be used.
fn unusable(code: &str, pointer: &str, message: impl Into<String>, action: &str) -> Diagnostic {
    let mut problem = Diagnostic::error(code, pointer, message, action);
    problem.artifact = Some(ENVELOPE.kind.to_owned());
    problem
}

const SERVICE_INVALID: &str = "flow.runtime.service-invalid";

/// The keys that a start needs, each with the document that it came from.
struct Keys {
    hasher: AuditKeyHasher,
    callers: (cfg::ProtectedSecret, jsonwebtoken::jwk::JwkSet),
    context: Option<(cfg::ProtectedSecret, CallContextVerifier)>,
}

fn read_keys(
    loaded: &cfg::LoadedRuntimeConfig<RuntimeConfig>,
) -> std::result::Result<Keys, Problem> {
    const AUDIT_KEY: &str =
        "Store at least 32 characters of random text, for example the output of openssl rand -hex 32.";
    let c = &loaded.config;
    let resolver = c
        .secret_providers
        .resolver(loaded.development.as_ref())
        .map_err(|error| Problem::secret("secretProviders", &error))?;
    let field = "audit.hashKeyRef";
    let raw = resolver
        .resolve_reference(&c.audit.hash_key_ref)
        .map_err(|error| match error {
            // The platform's words for this case also speak of binary keys,
            // and this key is text.
            cfg::SecretError::InvalidValue => Problem::content(
                field,
                &cfg::describe_secret_reason(field, &error),
                AUDIT_KEY,
            ),
            error => Problem::secret(field, &error),
        })?;
    let hasher =
        AuditProfile::production_from_secret_bytes(Zeroizing::new(raw.expose_secret().to_vec()))
            .map_err(|_too_short| Problem::content(field, "the audit key is too short", AUDIT_KEY))?
            .key_hasher();

    let field = "authentication.jwksSource.documentRef";
    let cfg::JwksSource::Static { document_ref } = &c.authentication.oidc.jwks_source else {
        return Err(Problem::content(
            field,
            "authentication.jwksSource must be static",
            "Write type: static, and name the key set with documentRef.",
        ));
    };
    let public = resolver
        .resolve_public_document(document_ref)
        .map_err(|error| Problem::secret(field, &error))?;
    let jwks = parse_static_jwks(public.expose_secret()).map_err(|error| {
        Problem::content(
            field,
            &error.to_string(),
            "Store the public keys of the issuer as a JSON Web Key Set.",
        )
    })?;

    let context = match &c.authentication.call_context {
        Some(config) => {
            let field = "authentication.callContext.jwksSource.documentRef";
            let keys = resolver
                .resolve_public_document_reference(config.document_ref())
                .map_err(|error| Problem::secret(field, &error))?;
            let verifier = CallContextVerifier::from_jwks_bytes(
                config.trust_domain.as_str(),
                keys.expose_secret(),
            )
            .map_err(|error| {
                Problem::content(
                    field,
                    &error.to_string(),
                    "Store the public keys of Session's call context as a JSON Web Key Set.",
                )
            })?;
            Some((keys, verifier.accept_direct_page_with_roles()))
        }
        None => None,
    };
    Ok(Keys {
        hasher,
        callers: (public, jwks),
        context,
    })
}

/// Read the roles of the service file. A mistake in that file keeps its place
/// there. If the file cannot be read, the problem has no source yet, because it
/// belongs to `service` in the runtime file.
pub fn read_service(
    path: &Path,
) -> std::result::Result<cfg::service_roles::ServiceRoles, Box<Diagnostic>> {
    use cfg::service_roles::ReadRolesError;
    cfg::service_roles::read_service_roles(path).map_err(|error| {
        let mistake = match &error {
            ReadRolesError::Invalid(report) => cfg::deciding_diagnostic(report.diagnostics()),
            ReadRolesError::Io(_) => None,
        };
        Box::new(mistake.cloned().unwrap_or_else(|| {
            unusable(
                SERVICE_INVALID,
                "/service",
                "service names a file that cannot be read",
                "Name the service definition, and check it with rstack service check.",
            )
        }))
    })
}

/// Where the package and the service file lie. An installation stays the same
/// when an identical copy lies elsewhere: `package.expectedDigest` pins the
/// content of the package, and [`Deployment`] records the roles of the service.
const PLACES: &[&str] = &["/package/root", "/service"];

fn load_config(
    path: &Path,
    posture: Option<&str>,
    diagnostic: &mut Option<Diagnostic>,
) -> Result<(
    cfg::LoadedRuntimeConfig<RuntimeConfig>,
    cfg::service_roles::ServiceRoles,
)> {
    registry_platform_crypto::tls::install_default_provider().map_err(invalid)?;
    let posture = declared(posture).map_err(invalid)?;
    let loaded = cfg::RuntimeConfigLoader::new(ENVELOPE, posture)
        .require_trusted_ownership()
        .places(PLACES)
        .load::<RuntimeConfig>(path)
        .map_err(|error| {
            *diagnostic = Some(startup_diagnostic(
                path,
                error.deciding_diagnostic().clone(),
            ));
            Error::Invalid
        })?;
    let c = &loaded.config;
    if let Some(problem) = rules::problems(c, loaded.development.as_ref())
        .into_iter()
        .next()
    {
        return Err(refuse(path, problem, diagnostic));
    }
    cfg::require_trusted_runtime_path(&c.service, posture.posture).map_err(|error| {
        let found = error.deciding_diagnostic();
        let problem = unusable(
            SERVICE_INVALID,
            "/service",
            format!(
                "service names a file that Flow does not use: {}",
                found.message
            ),
            &found.suggested_action,
        );
        *diagnostic = Some(startup_diagnostic(path, problem));
        Error::Invalid
    })?;
    if posture.posture == Posture::Production {
        cfg::require_trusted_runtime_path(&c.package.root, posture.posture).map_err(|error| {
            let found = error.deciding_diagnostic();
            let problem = unusable(
                "flow.runtime.package-unusable",
                "/package/root",
                format!(
                    "package.root names a directory that Flow does not use: {}",
                    found.message
                ),
                &found.suggested_action,
            );
            *diagnostic = Some(startup_diagnostic(path, problem));
            Error::Invalid
        })?;
        if let Some(file) = &c.secret_providers.file {
            cfg::validate_secret_root(&file.root).map_err(|error| {
                let mut problem = error.diagnostic();
                problem.artifact = Some(ENVELOPE.kind.to_owned());
                *diagnostic = Some(startup_diagnostic(path, problem));
                Error::Invalid
            })?;
        }
    }
    let roles = read_service(&c.service).map_err(|problem| {
        let file = if problem.source.is_some() {
            c.service.as_path()
        } else {
            path
        };
        *diagnostic = Some(startup_diagnostic(file, *problem));
        Error::Invalid
    })?;
    if let Some(problem) = rules::role_problem(c, &roles) {
        return Err(refuse(path, problem, diagnostic));
    }
    Ok((loaded, roles))
}

impl Database {
    /// For provider initialization before composing a Runtime. The same
    /// secret-provider and database transport rules apply to both pools.
    pub async fn from_runtime(path: &Path, posture: Option<&str>, migration: bool) -> Result<Self> {
        let (loaded, _) = load_config(path, posture, &mut None)?;
        Self::load_connection(path, &loaded, migration, &mut None).await
    }

    async fn load_connection(
        path: &Path,
        loaded: &cfg::LoadedRuntimeConfig<RuntimeConfig>,
        migration: bool,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Self> {
        let c = &loaded.config;
        let transport = c
            .database
            .declared_transport(loaded.development.as_ref())
            .map_err(invalid)?;
        let verified = transport == cfg::DatabaseTransport::VerifiedTls;
        let Destination { url, role, ca } = read_destination(loaded, migration, verified)
            .map_err(|problem| refuse(path, problem, diagnostic))?;
        let url = std::str::from_utf8(url.expose_secret()).map_err(invalid)?;
        let db = match transport {
            cfg::DatabaseTransport::LoopbackPlaintext if c.database.ca_bundle_ref.is_none() => {
                Database::local(url).await
            }
            cfg::DatabaseTransport::VerifiedTls => {
                Database::verified(url, ca.as_ref().map(|v| v.expose_secret())).await
            }
            _ => Err(Error::Incompatible),
        }?;
        Ok(db
            .with_posture(loaded.posture.posture(), &role, migration)?
            .with_retention(c.retention.clone()))
    }
}

/// Where the runtime file leads this program.
struct Destination {
    url: cfg::ProtectedSecret,
    /// The login of the service, also when a migration uses another one.
    role: String,
    ca: Option<cfg::ProtectedSecret>,
}

fn read_destination(
    loaded: &cfg::LoadedRuntimeConfig<RuntimeConfig>,
    migration: bool,
    verified: bool,
) -> std::result::Result<Destination, Problem> {
    let settings = &loaded.config.database;
    let resolver = loaded
        .config
        .secret_providers
        .resolver(loaded.development.as_ref())
        .map_err(|error| Problem::secret("secretProviders", &error))?;
    let read = |field: &str, reference: &str| -> std::result::Result<_, Problem> {
        let secret = resolver
            .resolve(reference)
            .map_err(|error| Problem::secret(field, &error))?;
        let address = std::str::from_utf8(secret.expose_secret())
            .ok()
            .and_then(|url| Database::transport_endpoint(url, verified).ok())
            .and_then(|endpoint| {
                let config =
                    registry_platform_postgres::parse_database_url(endpoint.as_str(), verified);
                Some((endpoint, config.ok()?.get_user()?.to_owned()))
            });
        // The parser's own words can repeat a part of the address.
        let Some((endpoint, login)) = address else {
            return Err(Problem::content(
                field,
                &format!("the address that {field} names is not one that Flow can use"),
                if verified {
                    "Store it as postgres://USER:PASSWORD@HOST:PORT/DATABASE, without an option except sslmode=require or sslmode=verify-full. Write a special character of the password as its percent code."
                } else {
                    "Store it as postgres://USER:PASSWORD@HOST:PORT/DATABASE with the host 127.0.0.1 or [::1], without an option except sslmode=disable. Write a special character of the password as its percent code."
                },
            ));
        };
        Ok((secret, endpoint, login))
    };
    let (runtime, service, role) = read("database.runtimeUrlRef", &settings.runtime_url_ref)?;
    // Never resolve the owner credential on the serving path. Both URLs
    // must agree on the destination before either driver makes a call.
    let url = if migration {
        let (owner, endpoint, _) = read("database.migrationUrlRef", &settings.migration_url_ref)?;
        if service.host() != endpoint.host()
            || service.port().unwrap_or(5432) != endpoint.port().unwrap_or(5432)
            || service.path() != endpoint.path()
        {
            return Err(Problem::other_database());
        }
        owner
    } else {
        runtime
    };
    let ca = match settings.ca_bundle_ref.as_ref().filter(|_| verified) {
        Some(reference) => {
            let field = "database.caBundleRef";
            let ca = resolver
                .resolve_public_document(reference)
                .map_err(|error| Problem::secret(field, &error))?;
            registry_platform_postgres::pem_root_store(ca.expose_secret()).map_err(|error| {
                Problem::content(field, error.message(), error.suggested_action())
            })?;
            Some(ca)
        }
        None => None,
    };
    Ok(Destination { url, role, ca })
}
