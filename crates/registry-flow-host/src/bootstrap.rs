// SPDX-License-Identifier: Apache-2.0
//! Compose an immutable runtime with operator-controlled product connections.
//! Each plan (including an older, still runnable plan) gets its own adapter
//! set. Neither the process nor an event supplies a URL, role or token.

mod account;
#[cfg(test)]
mod carry;
mod certificates;
mod contacts;
mod reviewed;
mod serving;
pub use serving::Report;

#[cfg(test)]
use crate::installation::{ENVELOPE, ENVELOPE_V2};
use crate::{
    caller::Caller,
    installation::{decode_export, Grant, Hook, Installation, Provider},
    NotificationInstallation, PermitInstallation, ProductOwner,
};
use async_trait::async_trait;
use registry_flow::{
    cli::{run_loaded, Cli, Operation},
    runtime::{startup_diagnostic, Providers, Runtime},
    Acceptance, Database, Error, HookField, HookSource, HookSubject, Invocation, Kind, Mode,
    Observation, Owner, Plan, Result,
};
use registry_flow_core::Activity;
use registry_platform_config::{self as cfg, SecretReference, SecretResolver};
use registry_platform_hooks::{DeliveryKey, DeliveryKeys};
use registry_platform_httputil::{
    client::{BearerToken, TokenError, TokenProvider},
    PeerPolicy,
};
use registry_platform_posture::{declared, DeclaredPosture};
use registry_platform_yaml::{Diagnostic, LocalId};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

struct Credential {
    resolver: Arc<SecretResolver>,
    reference: SecretReference,
}

#[async_trait]
impl TokenProvider for Credential {
    async fn bearer_token(&self) -> std::result::Result<BearerToken, TokenError> {
        let secret = self
            .resolver
            .resolve_reference(&self.reference)
            .map_err(|_no_resolved_credential| TokenError::Unavailable)?;
        BearerToken::new(
            std::str::from_utf8(secret.expose_secret())
                .map_err(|_non_utf8_credential| TokenError::Unavailable)?,
        )
    }
}

fn key(resolver: &SecretResolver, reference: &SecretReference) -> Result<DeliveryKey> {
    let value = resolver
        .resolve_binary_reference(reference)
        .map_err(crate::unavailable_reference)?;
    DeliveryKey::new(value.expose_secret()).map_err(|_private_key_details| Error::Invalid)
}

impl Hook {
    fn source(&self, resolver: &SecretResolver, versioned: bool) -> Result<HookSource> {
        let keys = DeliveryKeys::new(
            key(resolver, &self.hmac_sha256_key_ref)?,
            self.previous_hmac_sha256_key_ref
                .as_ref()
                .map(|r| key(resolver, r))
                .transpose()?,
        )
        .map_err(|_private_rotation_details| Error::Invalid)?;
        if self.predecessor_field.is_some() && (!versioned || self.action_id.is_some()) {
            return Err(Error::Incompatible);
        }
        let subject = match &self.action_id {
            None if versioned => HookSubject::BoundRecord {
                predecessor: self.predecessor_field.as_ref().map(ToString::to_string),
            },
            None => HookSubject::Record,
            Some(id) => HookSubject::Proposal {
                action_id: id.to_string(),
            },
        };
        Ok(HookSource {
            subject,
            keys,
            source: self.source.to_string(),
            event_type: self.event_type.to_string(),
            schema: self.schema.to_string(),
            replay_seconds: i64::from(self.replay_seconds.get()),
            object_type: self.object_type.to_string(),
            projection: self.fields()?,
        })
    }

    pub(crate) fn selection(source: &str) -> Result<HookField> {
        Ok(match source {
            "id" => HookField::Id,
            "reference" => HookField::Reference,
            "revision" => HookField::Revision,
            other => {
                let data = other.strip_prefix("data.").ok_or(Error::Invalid)?;
                // BReg signs projected filing fields inside its values object.
                // Select one explicit scalar, never an arbitrary path.
                let value = data.strip_prefix("values.");
                let field = value.unwrap_or(data);
                if field.is_empty()
                    || !field
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(Error::Invalid);
                }
                match value {
                    Some(name) => HookField::RecordValue(name.to_owned()),
                    None => HookField::Data(data.to_owned()),
                }
            }
        })
    }

    fn fields(&self) -> Result<BTreeMap<String, HookField>> {
        let mut projection = BTreeMap::new();
        for (field, source) in &self.projection {
            let selection = Self::selection(source.as_str())?;
            projection.insert(field.to_string(), selection);
        }
        Ok(projection)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Deployment {
    Proposed,
    Current,
    Prior,
}

struct Site {
    path: PathBuf,
    envelope: cfg::RuntimeEnvelope,
    posture: DeclaredPosture,
    report: cfg::PostureReport,
    revision: String,
    config: Installation,
    resolver: Arc<SecretResolver>,
    accounts: account::Accounts,
    /// Which contract, operation or step was refused first, for the operator's
    /// command only. A finding about the installation as a whole says more and
    /// goes before it.
    refusal: OnceLock<Diagnostic>,
}

impl Site {
    fn load(
        path: &Path,
        posture: DeclaredPosture,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Self> {
        let checked = crate::installation::read(path, posture, true);
        Self::from_config(path, posture, checked, diagnostic)
    }

    fn from_config(
        path: &Path,
        posture: DeclaredPosture,
        checked: crate::installation::Checked,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Self> {
        let (envelope, loaded, _) = checked.map_err(|(error, report)| {
            *diagnostic = cfg::deciding_diagnostic(report.diagnostics())
                .map(|problem| startup_diagnostic(path, problem.clone()));
            error
        })?;
        let providers = &loaded.config.secret_providers;
        if let (None, Some(file)) = (&loaded.development, &providers.file) {
            cfg::validate_secret_root(&file.root).map_err(|error| {
                let mut problem = error.diagnostic();
                problem.artifact = Some(envelope.kind.to_owned());
                *diagnostic = Some(problem);
                match error {
                    cfg::SecretRootError::Unavailable => Error::Unavailable,
                    _ => Error::Invalid,
                }
            })?;
        }
        let resolver = Arc::new(
            providers
                .resolver(loaded.development.as_ref())
                .map_err(|_invalid_secret_root| Error::Invalid)?,
        );
        Ok(Self {
            path: path.to_owned(),
            envelope,
            posture,
            report: loaded.posture,
            revision: loaded.effective_digest,
            config: loaded.config,
            resolver,
            accounts: Default::default(),
            refusal: OnceLock::new(),
        })
    }

    fn validate(
        &self,
        plan: &registry_flow_core::Plan,
        roles: &cfg::service_roles::ServiceRoles,
        prior: bool,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<()> {
        self.config
            .validate_deployment(plan, roles, prior, diagnostic)
            .inspect_err(|_| self.locate(diagnostic))
    }

    fn load_runtime(
        &self,
        runtime: &Path,
        posture: Option<&str>,
        owner: Arc<dyn Owner>,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Runtime> {
        let providers = self.providers(owner, diagnostic)?;
        Runtime::load_with_diagnostic(runtime, posture, providers, diagnostic).inspect_err(
            |error| {
                if diagnostic.is_some() {
                    return;
                }
                *diagnostic = match error {
                    Error::Incompatible | Error::Denied => {
                        self.config
                            .startup_misfit(&self.path, runtime, self.posture)
                    }
                    _ => refusal::unnamed_person(error),
                };
            },
        )
    }

    fn locate(&self, diagnostic: &mut Option<Diagnostic>) {
        *diagnostic = diagnostic
            .take()
            .map(|problem| startup_diagnostic(&self.path, problem));
    }

    fn providers(
        &self,
        owner: Arc<dyn Owner>,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<Providers> {
        let mut digests = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        let mut hooks = BTreeMap::new();
        for (alias, provider) in &self.config.providers {
            let raw = self
                .resolver
                .resolve_public_document_reference(&provider.contract_ref)
                .map_err(crate::unavailable_reference)?;
            let export = decode_export(
                raw.expose_secret(),
                provider.provider.as_str(),
                provider.expected_digest.as_str(),
            )
            .map_err(|error| {
                self.refuse_contract(alias.as_str(), provider, raw.expose_secret(), error)
            })?;
            self.config.version(&export).map_err(|error| {
                *diagnostic = self.config.contract_misfit(&export);
                self.locate(diagnostic);
                self.refuse_format(alias.as_str(), error)
            })?;
            if digests
                .insert(
                    export.provider.clone(),
                    provider.expected_digest.to_string(),
                )
                .is_some()
            {
                return Err(Error::Incompatible);
            }
            for name in provider.operations.keys() {
                let binding = provider.binding(name.as_str(), &export).map_err(|error| {
                    self.refuse_operation(alias.as_str(), name.as_str(), provider, &export, error)
                })?;
                bindings.insert(format!("{alias}.{name}"), binding);
            }
        }
        for (id, hook) in &self.config.hooks {
            hooks.insert(
                id.to_string(),
                hook.source(&self.resolver, self.config.capability_version.is_some())?,
            );
        }
        Ok(Providers {
            schedules: self
                .config
                .schedules
                .iter()
                .map(|(id, g)| (id.to_string(), g.state))
                .collect(),
            owner,
            bindings,
            hooks,
            digests,
            revision: self.revision.clone(),
        })
    }

    fn provider(&self, alias: &str) -> Result<&Provider> {
        self.config
            .providers
            .get(&LocalId::new(alias).map_err(|_invalid_provider_id| Error::Invalid)?)
            .ok_or(Error::Incompatible)
    }

    fn grant(&self, operation: &str) -> Result<&Grant> {
        let (alias, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        self.provider(alias)?
            .operations
            .get(&LocalId::new(name).map_err(|_invalid_operation_id| Error::Invalid)?)
            .ok_or(Error::Denied)
    }

    /// Where the installation does not say how a person signs in. A Document
    /// Store that verifies call contexts gives such a person no access. Only
    /// that store knows whether it does, so this informs the reader of a plan
    /// and refuses nothing. It names no person.
    fn unnamed_sign_in_issuers(&self, plan: &registry_flow_core::Plan) -> Result<Option<Value>> {
        let mut lists = Vec::new();
        let mut inputs = Vec::new();
        for process in plan.processes.values() {
            let mut steps = Vec::new();
            for step in process.steps.values().filter(|s| {
                matches!(
                    s.kind,
                    registry_flow_core::Kind::User | registry_flow_core::Kind::Service
                )
            }) {
                let operation = plan.operation(step).ok_or(Error::Incompatible)?;
                let grant = self.grant(&step.reference)?;
                if grant.variants.is_none() {
                    continue;
                }
                if let (Some(delivery), Some(selector)) = (
                    &grant.selection(operation)?.delivery,
                    operation.settings.get("selector"),
                ) {
                    if let Some(rows) = delivery.readers(&self.resolver, &process.id, selector)? {
                        steps.push((step.id.as_str(), rows));
                    }
                }
            }
            lists.extend(crate::delivery::unnamed(&process.id, &steps));
            let has = |name: &str| process.input.contains_key(name);
            if self.config.documents.is_some()
                && has("recipient")
                && has("contact")
                && !has("recipientSignInIssuer")
            {
                inputs.push(&process.id);
            }
        }
        let readers: Vec<_> = self
            .config
            .publication
            .iter()
            .flat_map(|publication| &publication.readers)
            .filter(|(_, reader)| reader.recipient_sign_in_issuer.is_none())
            .map(|(name, _)| name.to_string())
            .collect();
        if lists.is_empty() && inputs.is_empty() && readers.is_empty() {
            return Ok(None);
        }
        let mut note = serde_json::json!({
            "remedy":"If the Document Store verifies call contexts, name recipientSignInIssuer for each of these people before the first case. Take the issuer and the subject of a person from the same sign-in.",
        });
        if !lists.is_empty() {
            note["lists"] = serde_json::json!(lists);
        }
        if !readers.is_empty() {
            note["readers"] = serde_json::json!(readers);
        }
        if !inputs.is_empty() {
            note["startInputs"] = serde_json::json!(inputs);
        }
        Ok(Some(note))
    }

    fn token(&self, operation: &str) -> Result<Arc<dyn TokenProvider>> {
        self.token_from(operation, &self.resolver)
    }

    /// Reads the token, or the client, from the given secret providers.
    fn token_from(
        &self,
        operation: &str,
        resolver: &Arc<SecretResolver>,
    ) -> Result<Arc<dyn TokenProvider>> {
        if let Some(client) = &self.grant(operation)?.private_key_jwt {
            return Ok(Arc::new(self.accounts.get(client, resolver)));
        }
        Ok(Arc::new(Credential {
            resolver: resolver.clone(),
            reference: self
                .grant(operation)?
                .token_ref
                .clone()
                .ok_or(Error::Denied)?,
        }))
    }

    /// The client with which the host fetches the tokens of this operation.
    fn account(&self, operation: &str) -> Option<account::Account> {
        let client = self.grant(operation).ok()?.private_key_jwt.as_ref()?;
        Some(self.accounts.get(client, &self.resolver))
    }

    /// Whether this operation can sign in now. Asked before a request is
    /// reserved, so an absent sign-in service uses up nothing of it.
    async fn signed_in(&self, operation: &str) -> Result<()> {
        // An operation without a credential has nothing to wait for.
        let (Ok(grant), Ok(token)) = (self.grant(operation), self.token(operation)) else {
            return Ok(());
        };
        // Leaves the check enough time to say what it waited for.
        let budget = Duration::from_millis(grant.attempt_timeout_milliseconds.get().into()) / 2;
        match tokio::time::timeout(budget, token.bearer_token()).await {
            Ok(Ok(_token)) => Ok(()),
            Ok(Err(error)) if crate::no_token(error) == Error::Denied => Err(Error::Denied),
            Ok(Err(_)) | Err(_) => Err(Error::NoToken),
        }
    }

    /// Why this operation has no token now. An operation without a credential
    /// misses none.
    async fn missing_token(&self, operation: &str) -> Option<TokenError> {
        match self.account(operation) {
            Some(account) => account.failure().await,
            None => self.token(operation).ok()?.bearer_token().await.err(),
        }
    }

    /// An earlier installation signs in with the present token or client, its
    /// key, scopes and resource. `check_prior` has admitted every one of them.
    /// From here on it shares the present clients. Until then it has its own,
    /// because the same reference can lead to another secret there.
    fn adopt_credentials(&mut self, active: &Site) {
        self.accounts = active.accounts.clone();
        for (alias, provider) in &mut self.config.providers {
            for (name, grant) in &mut provider.operations {
                if let Ok(present) = active.grant(&format!("{alias}.{name}")) {
                    grant.private_key_jwt = present.private_key_jwt.clone();
                    grant.token_ref = present.token_ref.clone();
                }
            }
        }
    }

    /// The open requests of `operation` were sent with the credential of an
    /// earlier installation, which gives this token. The token or client that
    /// follows it must be the same account. A token that has ended still names
    /// its account.
    async fn same_account(&self, earlier: Arc<dyn TokenProvider>, operation: &str) -> Result<()> {
        let Ok(token) = earlier.bearer_token().await else {
            return Err(self.refuse_switch(operation, SwitchProblem::EarlierWithoutToken));
        };
        let Some(account) = Caller::of(token).id().cloned() else {
            return Err(self.refuse_switch(operation, SwitchProblem::NamesNobody));
        };
        let Ok(token) = self.token(operation)?.bearer_token().await else {
            return Err(self.refuse_switch(operation, SwitchProblem::WithoutToken));
        };
        if Caller::of(token).id() != Some(&account) {
            return Err(self.refuse_switch(operation, SwitchProblem::OtherAccount));
        }
        Ok(())
    }

    fn endpoint(&self, alias: &str) -> Result<url::Url> {
        self.provider(alias)?.service_endpoint()
    }

    fn bind(
        &self,
        runtime: &Runtime,
        database: Option<&Database>,
        deployment: Deployment,
        diagnostic: &mut Option<Diagnostic>,
    ) -> Result<BoundOwner> {
        let package = runtime.plan.package();
        let checked = runtime.plan.checked();
        self.validate(
            checked,
            runtime.service_roles(),
            deployment == Deployment::Prior,
            diagnostic,
        )
        .map_err(|error| self.refuse_deployment(checked, error))?;
        let mut owner = ProductOwner::new(package, &package.binding_revision()?)?;
        if checked.capability_version.is_some() {
            self.install_components(runtime, database, &mut owner, deployment)?;
        }
        for (operation, binding) in &package.bindings {
            let (alias, name) = operation.split_once('.').ok_or(Error::Invalid)?;
            let contract = checked.contracts.get(alias).ok_or(Error::Incompatible)?;
            let variants = contract.operations.get(name).ok_or(Error::Incompatible)?;
            if variants
                .iter()
                .all(|op| op.activity == Activity::NotifyASystem)
            {
                owner.install_notification(
                    operation,
                    NotificationInstallation {
                        endpoint: self.endpoint(alias)?,
                        destination: binding.destination.clone(),
                        version: contract
                            .version
                            .parse()
                            .map_err(|_invalid_contract_version| Error::Invalid)?,
                        business_uniqueness: binding.business_uniqueness,
                        token: self.token(operation)?,
                    },
                )?;
            }
        }
        if let Some(c) = &self.config.permit {
            crate::permit::check_plan(checked, &c.policy)?;
            owner.install_permit(
                PermitInstallation {
                    register_url: self.endpoint("register")?,
                    office_url: self.endpoint("offices")?,
                    read_profile: self.grant("register.read")?.profile.to_string(),
                    issue_profile: self.grant("register.action")?.profile.to_string(),
                    producer_profile: self.grant("offices.review")?.profile.to_string(),
                    source: c.source.to_string(),
                    producer_id: c.producer_id.to_string(),
                    record_type: c.record_type.to_string(),
                    record_route: c.record_route.to_string(),
                    policy: c.policy.binding()?,
                    initiator_issuer: c.initiator_issuer.to_string(),
                    initiator_claim: c.initiator_claim.to_string(),
                    read_token: self.token("register.read")?,
                    issue_token: self.token("register.action")?,
                    office_token: self.token("offices.review")?,
                },
                PeerPolicy::from_posture(self.posture.posture),
            )?;
        }
        if let Some(pins) = self.config.permit.as_ref().and_then(|p| p.answers.as_ref()) {
            if self.grant("offices.ask")?.profile != self.grant("offices.review")?.profile {
                return Err(Error::Incompatible);
            }
            let questions = checked
                .contracts
                .get("offices")
                .and_then(|p| p.operations.get("ask"))
                .ok_or(Error::Incompatible)?;
            let mut installed = Vec::new();
            for (office, pin) in pins {
                let policy = pin.binding()?;
                let mut variants = questions.iter().filter(|op| {
                    op.activity == Activity::AskAnOffice
                        && op.settings.get("policy") == Some(&policy.id)
                        && op.settings.get("version").map_or("1", String::as_str) == policy.version
                        && op.settings.get("office").map(String::as_str) == Some(office.as_str())
                });
                let op = variants.next().ok_or(Error::Incompatible)?;
                if variants.next().is_some() || op.initiator.is_none() {
                    return Err(Error::Incompatible);
                }
                installed.push(crate::permit::AnswerPin::new(
                    policy,
                    office.to_string(),
                    &op.outputs,
                    self.token("offices.ask")?,
                )?);
            }
            for step in checked
                .processes
                .values()
                .flat_map(|p| p.steps.values())
                .filter(|step| step.reference == "offices.ask")
            {
                if !installed.iter().any(|pin| {
                    step.settings.get("policy") == Some(&pin.policy.id)
                        && step.settings.get("version").map_or("1", String::as_str)
                            == pin.policy.version
                        && step.settings.get("office") == Some(&pin.office)
                }) {
                    return Err(Error::Incompatible);
                }
            }
            owner.install_answers(installed)?;
        }
        if let Some(config) = &self.config.documents {
            let database = database.ok_or(Error::Incompatible)?;
            owner.install_documents(self.certificates(config, runtime, database)?)?;
        }
        if let Some(config) = &self.config.publication {
            if config.readers.is_empty() {
                return Err(Error::Incompatible);
            }
            let database = database.ok_or(Error::Incompatible)?;
            owner.install_publication(self.publication(config, runtime, database)?)?;
        }
        owner.validate()?;
        Ok(BoundOwner {
            prior: None,
            owner,
            plan: runtime.plan.clone(),
            v2: checked.composition.is_some(),
        })
    }

    fn install_components(
        &self,
        runtime: &Runtime,
        database: Option<&Database>,
        owner: &mut ProductOwner,
        deployment: Deployment,
    ) -> Result<()> {
        use crate::binding::{Connection, Context};
        let proposed = deployment == Deployment::Proposed;
        let plan = runtime.plan.checked();
        let mut connections = BTreeMap::new();
        for (operation, binding) in &runtime.plan.package().bindings {
            let (alias, _) = operation.split_once('.').ok_or(Error::Invalid)?;
            if self.grant(operation)?.external() || self.grant(operation)?.direct() {
                continue;
            }
            connections.insert(
                operation.clone(),
                Connection {
                    profile: self.grant(operation)?.profile.to_string(),
                    endpoint: self.endpoint(alias)?,
                    token: self.token(operation)?,
                    binding: binding.clone(),
                },
            );
        }
        let mut selected = std::collections::BTreeSet::new();
        for process in plan.processes.values() {
            for step in process.steps.values().filter(|s| {
                matches!(
                    s.kind,
                    registry_flow_core::Kind::User | registry_flow_core::Kind::Service
                )
            }) {
                let mut install = || -> Result<()> {
                    let operation = plan.operation(step).ok_or(Error::Incompatible)?;
                    let grant = self.grant(&step.reference)?;
                    let variant = grant.selection(operation)?;
                    self.check_reviewed(plan, process, step, variant)?;
                    selected.insert((&step.reference, &step.settings));
                    if operation.activity == Activity::NotifyASystem {
                        crate::components::check_notification(process, step, operation)?;
                        return Ok(());
                    }
                    if let Some(external) = &variant.external {
                        if plan.composition.is_none() {
                            return Err(Error::Incompatible);
                        }
                        let (alias, _) = step.reference.split_once('.').ok_or(Error::Invalid)?;
                        let origin = self
                            .provider(alias)?
                            .endpoint
                            .as_ref()
                            .ok_or(Error::Incompatible)?;
                        let reader = external.install(
                            runtime.plan.package(),
                            &process.id,
                            step,
                            operation,
                            origin,
                            self.posture.posture,
                        )?;
                        owner.install_component(&process.id, step, Arc::new(reader))?;
                        return Ok(());
                    }
                    if let Some(config) = &variant.direct_http {
                        let (alias, _) = step.reference.split_once('.').ok_or(Error::Invalid)?;
                        let package = runtime.plan.package();
                        let context = Context {
                            plan,
                            process,
                            step,
                            operation,
                            binding: package.bindings.get(&step.reference).ok_or(Error::Denied)?,
                            profile: grant.profile.to_string(),
                            endpoint: self.provider(alias)?.endpoint.as_ref().map(|v| v.to_url()),
                            token: config
                                .protected()
                                .then(|| self.token(&step.reference))
                                .transpose()?,
                            peer: PeerPolicy::from_posture(self.posture.posture),
                            database,
                            proposed,
                            resolver: self.resolver.clone(),
                            connections: &connections,
                        };
                        owner.install_component(
                            &process.id,
                            step,
                            crate::external::install(config, package, context)?,
                        )?;
                        return Ok(());
                    }
                    let conn = connections.get(&step.reference).ok_or(Error::Denied)?;
                    let context = Context {
                        plan,
                        process,
                        step,
                        operation,
                        binding: &conn.binding,
                        profile: conn.profile.clone(),
                        endpoint: conn.endpoint.clone(),
                        token: conn.token.clone(),
                        peer: PeerPolicy::from_posture(self.posture.posture),
                        database,
                        proposed,
                        resolver: self.resolver.clone(),
                        connections: &connections,
                    };
                    owner.install_component(
                        &process.id,
                        step,
                        variant.install(context, deployment == Deployment::Prior)?,
                    )?;
                    Ok(())
                };
                install().map_err(|error| self.refuse_step(plan, process, step, error))?;
            }
        }
        // A grant for an unselected settings combination has no consumer.
        let total = self
            .config
            .providers
            .values()
            .flat_map(|p| p.operations.values())
            .filter_map(|g| g.variants.as_ref())
            .map(Vec::len)
            .sum::<usize>();
        if total != selected.len() {
            return Err(self.refuse_unused(&selected));
        }
        Ok(())
    }

    fn in_this_file(&self, mut problem: Diagnostic) -> Diagnostic {
        problem.artifact = Some(self.envelope.kind.to_owned());
        problem.source = Some(registry_platform_yaml::Source {
            file: self.path.display().to_string(),
            line: None,
            column: None,
        });
        problem
    }

    /// Name the limit that refuses a new plan. The host serves nothing until
    /// the operator corrects it, and the error code alone does not say why.
    fn limit_problem(&self, plan: &registry_flow_core::Plan) -> Option<Diagnostic> {
        for (alias, provider) in &self.config.providers {
            for (name, grant) in &provider.operations {
                for (index, variant) in grant.variants.iter().flatten().enumerate() {
                    let low = plan
                        .contracts
                        .get(alias.as_str())
                        .and_then(|contract| contract.operations.get(name.as_str()))
                        .and_then(|ops| ops.iter().find(|op| op.settings == variant.settings))
                        .and_then(registry_flow_core::Operation::direct_http)
                        .zip(variant.direct_http.as_ref())
                        .and_then(|(mapping, config)| config.too_low(mapping));
                    if let Some((field, asked, allowed)) = low {
                        return Some(self.in_this_file(Diagnostic::error(
                            "flow.installation.limit-too-low",
                            format!("/providers/{alias}/operations/{name}/variants/{index}/directHttp/{field}"),
                            format!("{alias}.{name} asks for {field} {asked}, but this installation allows {allowed}."),
                            "Raise the limit, or activate a package that asks for less.",
                        )));
                    }
                }
            }
        }
        None
    }

    /// Name the operation whose earlier and active key sets contradict each
    /// other.
    fn key_problem(&self) -> Option<Diagnostic> {
        for (alias, provider) in &self.config.providers {
            for (name, grant) in &provider.operations {
                for (index, variant) in grant.variants.iter().flatten().enumerate() {
                    let evidence = variant.evidence.as_ref();
                    if let Some(id) = evidence.and_then(|e| e.ambiguous_key(&self.resolver)) {
                        return Some(self.in_this_file(Diagnostic::error(
                            "flow.installation.ambiguous-key",
                            format!("/providers/{alias}/operations/{name}/variants/{index}/evidence/jwksRef"),
                            format!("The earlier and the active key set of {alias}.{name} use the key ID {id} for two different keys. A new key needs a new ID."),
                            "Correct the key set of the active installation and its digest.",
                        )));
                    }
                }
            }
        }
        None
    }

    fn evidence(&self) -> impl Iterator<Item = &crate::evidence::Config> {
        self.config
            .providers
            .values()
            .flat_map(|provider| provider.operations.values())
            .flat_map(|grant| grant.variants.iter().flatten())
            .filter_map(|variant| variant.evidence.as_ref())
    }

    fn revoke(&mut self, keys: &BTreeSet<String>) {
        self.config
            .providers
            .values_mut()
            .flat_map(|provider| provider.operations.values_mut())
            .flat_map(|grant| grant.variants.iter_mut().flatten())
            .filter_map(|variant| variant.evidence.as_mut())
            .for_each(|evidence| evidence.revoke(keys));
    }

    /// Take the rules for reaching a partner from the active installation, and
    /// the Evidence keys that it pins for the same operation of the same
    /// service. `check_prior` has already compared what each request says.
    fn follow(&mut self, active: &Self) -> Result<()> {
        for (alias, provider) in &mut self.config.providers {
            let current = active.provider(alias.as_str())?;
            let same = same_service(current, provider);
            for (name, grant) in &mut provider.operations {
                let binding = grant.attempt_timeout_milliseconds;
                for variant in grant.variants.iter_mut().flatten() {
                    let installed = current
                        .operations
                        .get(name)
                        .into_iter()
                        .flat_map(|g| g.variants.iter().flatten())
                        .find(|v| v.settings == variant.settings);
                    if let (true, Some(evidence), Some(now)) = (
                        same,
                        &mut variant.evidence,
                        installed.and_then(|v| v.evidence.as_ref()),
                    ) {
                        evidence.follow(now);
                    }
                    if variant.external.is_none() && variant.direct_http.is_none() {
                        continue;
                    }
                    let installed = installed.ok_or(Error::Denied)?;
                    if let Some(read) = &mut variant.external {
                        let rules = installed.external.as_ref().ok_or(Error::Denied)?;
                        *read = crate::external::Config {
                            allowed_private_cidrs: rules.allowed_private_cidrs.clone(),
                            maximum_response_bytes: rules.maximum_response_bytes,
                        };
                    }
                    if let Some(request) = &mut variant.direct_http {
                        let rules = installed.direct_http.as_ref().ok_or(Error::Denied)?;
                        request.follow(rules, binding);
                    }
                }
            }
        }
        Ok(())
    }

    fn still_installed(&self, request: &Invocation) -> Result<()> {
        let (alias, _) = request
            .operation
            .split_once('.')
            .ok_or(Error::Incompatible)?;
        let provider = self.provider(alias)?;
        let current = crate::installation::selectors::load(&self.path, self.envelope, self.posture)
            .map_err(|error| {
                if error
                    .diagnostics()
                    .iter()
                    .any(|d| d.code == cfg::UNAVAILABLE_CODE)
                {
                    Error::Unavailable
                } else {
                    Error::Denied
                }
            })?;
        if current.effective_digest != self.revision {
            return Err(Error::Denied);
        }
        let bytes = self
            .resolver
            .resolve_public_document_reference(&provider.contract_ref)
            .map_err(crate::unavailable_reference)?;
        if cfg::sha256_uri(bytes.expose_secret()) != provider.expected_digest.as_str() {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

/// The worker allows three attempts' time for authorization and preparation.
const ACCESS_ATTEMPTS: u32 = 3;

struct BoundOwner {
    prior: Option<Box<Site>>,
    owner: ProductOwner,
    plan: Arc<registry_flow::InstalledPlan>,
    /// The worker of this package keeps a request apart that never left.
    v2: bool,
}

impl BoundOwner {
    /// Name the operation that cannot be used, and why. A missing token comes
    /// first, because no owner has judged anything without one.
    async fn preflight_problem(
        &self,
        site: &Site,
        process: &str,
        step: &str,
        error: Error,
    ) -> (Error, Option<Diagnostic>) {
        let site = self.prior.as_deref().unwrap_or(site);
        let plan = self.plan.checked();
        let Some(called) = plan.processes.get(process).and_then(|p| p.steps.get(step)) else {
            return (error, None);
        };
        let missing = site.missing_token(&called.reference).await;
        let (error, found) = if missing.is_some() {
            (Error::NoToken, None)
        } else {
            let found = match self.owner.component_finding(process, step).await {
                Some(finding) => Some(finding),
                None => self.step_problem(site, called, &error),
            };
            (error, found)
        };
        let problem = found.unwrap_or_else(|| site.unusable(&called.reference, &error, missing));
        (error, Some(site.in_this_file(problem)))
    }

    /// Name the operation whose own files cannot be used.
    fn file_problem(
        &self,
        site: &Site,
        process: &str,
        step: &str,
        error: &Error,
    ) -> Option<Diagnostic> {
        let site = self.prior.as_deref().unwrap_or(site);
        let plan = self.plan.checked();
        let called = plan.processes.get(process)?.steps.get(step)?;
        let problem = self
            .step_problem(site, called, error)
            .unwrap_or_else(|| site.unusable_file(&called.reference, error));
        Some(site.in_this_file(problem))
    }

    fn step_problem(
        &self,
        site: &Site,
        step: &registry_flow_core::Step,
        error: &Error,
    ) -> Option<Diagnostic> {
        let plan = self.plan.checked();
        let variant = site
            .grant(&step.reference)
            .ok()?
            .selection(plan.operation(step)?)
            .ok()?;
        match (&variant.human, &variant.delivery) {
            (Some(human), _) => human.preflight_problem(&step.reference),
            (None, Some(_)) => {
                crate::delivery::preflight_problem(step, plan.operation(step)?, error)
            }
            _ => None,
        }
    }
}

/// Whether the worker takes this answer to a first dispatch as proof that its
/// owner has nothing, or gives the attempt back, which says the same later. It
/// speaks for one try alone. An owner may take a request and then deny the
/// account a further call of the same try, so after a denial such an answer
/// proves nothing.
fn counts_as_unsent(answer: &Observation) -> bool {
    matches!(
        answer,
        Observation::NotDispatched
            | Observation::Busy { .. }
            | Observation::Refused
            | Observation::RecipientIssuerUnknown
            | Observation::OtherAccount
            | Observation::ReturnUnavailable
    )
}

struct Dispatch {
    site: Site,
    by_revision: OnceLock<BTreeMap<String, BoundOwner>>,
    checks: serving::Checks,
}
impl Dispatch {
    /// The worker applies the time limit of the approved binding. An earlier
    /// run also ends each attempt at the limit of the active installation.
    async fn within<T: Send>(
        &self,
        request: &Invocation,
        attempts: u32,
        call: impl Future<Output = T> + Send,
    ) -> Result<T> {
        let carried = self
            .by_revision
            .get()
            .and_then(|b| b.get(&request.binding_revision))
            .is_some_and(|bound| bound.prior.is_some());
        if !carried {
            return Ok(call.await);
        }
        let limit = self
            .site
            .grant(&request.operation)?
            .attempt_timeout_milliseconds;
        tokio::time::timeout(Duration::from_millis(limit.get().into()) * attempts, call)
            .await
            .map_err(|_active_limit_elapsed| Error::Unavailable)
    }

    fn owner(&self, request: &Invocation) -> Result<(&ProductOwner, Invocation)> {
        let bound = self
            .by_revision
            .get()
            .and_then(|b| b.get(&request.binding_revision))
            .ok_or(Error::Denied)?;
        let selected = crate::selection::select(bound.plan.checked(), request)?;
        self.site.still_installed(request)?;
        if let Some(prior) = &bound.prior {
            prior.still_installed(request)?;
        }
        Ok((&bound.owner, selected))
    }

    fn bound(&self, request: &Invocation) -> Option<&BoundOwner> {
        self.by_revision.get()?.get(&request.binding_revision)
    }

    /// Whether another try can bring a fresh token. Only a client of the host
    /// can fetch one, and an account does so at most twice a minute.
    async fn renewed(&self, operation: &str, since: Instant) -> Result<bool> {
        match self.site.account(operation) {
            Some(account) => account
                .renew(since)
                .await
                .map_err(|_no_fresh_token| Error::NoToken),
            None => Ok(false),
        }
    }

    /// A refusal took nothing. The same call may follow once more, unless its
    /// receiver could not recognise it as the same.
    fn repeatable(&self, request: &Invocation, mode: Mode) -> bool {
        let binding = self
            .bound(request)
            .and_then(|bound| bound.plan.package().bindings.get(&request.operation));
        match mode {
            Mode::Lookup | Mode::Close => true,
            Mode::Dispatch => {
                binding.is_some_and(|b| b.business_uniqueness || b.kind == Kind::Read)
            }
            Mode::ResumeUpload => false,
        }
    }
}

#[async_trait]
impl Owner for Dispatch {
    fn completion_field(&self, request: &Invocation) -> Option<&str> {
        // Read the immutable binding of this invocation, including prior
        // deployments. Never consult the current selection on replay.
        let bound = self.by_revision.get()?.get(&request.binding_revision)?;
        let selected = crate::selection::select(bound.plan.checked(), request).ok()?;
        bound.owner.completion_field(&selected)
    }

    fn reconciliation_role(&self, request: &Invocation) -> Option<&str> {
        // Require both the originally approved operation and its current installation.
        self.owner(request).ok()?;
        let bound = self.by_revision.get()?.get(&request.binding_revision)?;
        let original = bound.prior.as_deref().unwrap_or(&self.site);
        let role = original
            .grant(&request.operation)
            .ok()?
            .reconciliation_role
            .as_ref()?;
        (self
            .site
            .grant(&request.operation)
            .ok()?
            .reconciliation_role
            .as_ref()
            == Some(role))
        .then_some(role.as_str())
    }

    fn access_profile(&self, operation: &str) -> Option<&str> {
        Some(self.site.grant(operation).ok()?.profile.as_str())
    }

    fn migrations(&self) -> &'static [registry_flow::Migration] {
        self.by_revision
            .get()
            .and_then(|owners| {
                owners
                    .values()
                    .map(|bound| bound.owner.migrations())
                    .find(|m| !m.is_empty())
            })
            .unwrap_or(&[])
    }

    async fn fits(&self, request: &Invocation, mode: Mode) -> Result<()> {
        crate::on_behalf(request, self.admits(request, mode)).await
    }

    async fn route(&self, request: &Invocation) -> Result<Option<Value>> {
        crate::on_behalf(request, self.present_route(request)).await
    }

    fn not_serving(&self) -> Vec<registry_flow::NotServing> {
        self.waiting()
    }

    async fn watch(&self) {
        self.open_all().await;
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        let (owner, selected) = self.owner(request)?;
        self.within(
            request,
            ACCESS_ATTEMPTS,
            crate::on_behalf(request, async {
                self.site.signed_in(&request.operation).await?;
                let since = Instant::now();
                match owner.access(&selected).await {
                    Err(Error::Denied) if self.renewed(&request.operation, since).await? => {
                        owner.access(&selected).await
                    }
                    answer => answer,
                }
            }),
        )
        .await?
    }

    async fn permits(&self, request: &Invocation) -> bool {
        match self.owner(request) {
            Ok((owner, selected)) => matches!(
                self.within(
                    request,
                    ACCESS_ATTEMPTS,
                    crate::on_behalf(request, owner.permits(&selected))
                )
                .await,
                Ok(true)
            ),
            Err(_no_verified_owner) => false,
        }
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        let (owner, selected) = self.owner(request)?;
        self.within(
            request,
            ACCESS_ATTEMPTS,
            crate::on_behalf(request, async {
                self.admits(request, Mode::Dispatch).await?;
                owner.prepare(&selected).await
            }),
        )
        .await?
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        match self.owner(request) {
            Ok((owner, selected)) => {
                if mode == Mode::Dispatch {
                    let Some(bound) = self
                        .by_revision
                        .get()
                        .and_then(|b| b.get(&request.binding_revision))
                    else {
                        return Observation::Denied;
                    };
                    if let Some(refused) =
                        crate::evidence::unsent(bound.plan.checked(), &selected, chrono::Utc::now())
                    {
                        return refused;
                    }
                }
                let exchange = async {
                    let v2 = self.bound(request).is_some_and(|bound| bound.v2);
                    let ask = || async {
                        let observed = owner.observe(&selected, mode, accepted);
                        // A direct call owns its timeout and knows whether it left the host.
                        let answer = if self.site.grant(&request.operation).is_ok_and(Grant::direct)
                        {
                            observed.await
                        } else {
                            self.within(request, 1, observed)
                                .await
                                .unwrap_or_else(crate::failed_attempt)
                        };
                        match answer {
                            // The v1alpha1 worker knows no refusal of one request.
                            Observation::Refused if !v2 => Observation::Denied,
                            answer => answer,
                        }
                    };
                    let since = Instant::now();
                    let answer = ask().await;
                    if !matches!(answer, Observation::Denied | Observation::Refused) {
                        return answer;
                    }
                    match self.renewed(&request.operation, since).await {
                        _ if !self.repeatable(request, mode) => answer,
                        Ok(true) => {
                            let again = ask().await;
                            if mode == Mode::Dispatch
                                && matches!(answer, Observation::Denied)
                                && counts_as_unsent(&again)
                            {
                                Observation::Unknown
                            } else {
                                again
                            }
                        }
                        Ok(false) => answer,
                        // Nobody can say yet whether a fresh token fares better.
                        // Only a refused request took nothing for certain.
                        Err(_no_fresh_token)
                            if mode == Mode::Dispatch && matches!(answer, Observation::Refused) =>
                        {
                            Observation::NotDispatched
                        }
                        Err(_no_fresh_token) => Observation::Unknown,
                    }
                };
                crate::on_behalf(request, self.guarded(request, mode, accepted, exchange)).await
            }
            Err(Error::Unavailable) => Observation::Unknown,
            Err(_no_authorized_route) => Observation::Denied,
        }
    }
}

mod catalogue;
mod refusal;
pub use catalogue::{catalogue, catalogue_target};
use refusal::SwitchProblem;

pub async fn run(cli: Cli, installation: &Path) -> Result<Value> {
    run_with_prior(cli, installation, &[]).await
}

/// The same endpoint of the same provider for the same audience.
fn same_service(installed: &Provider, original: &Provider) -> bool {
    let endpoint = |p: &Provider| p.endpoint.as_ref().map(|u| u.to_url());
    installed.provider == original.provider
        && installed.audience == original.audience
        && endpoint(installed) == endpoint(original)
}

/// A prior deployment retains its checked exports, never an old grant.
/// Require today's same identities, recipients, routes and operation access.
/// The answer names each operation that goes from a token to a client of the
/// host, or back. Before an approval, `Site::same_account` must confirm each of them.
fn check_prior(
    active: &Site,
    old: &Site,
    current: &Runtime,
    prior: &Runtime,
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Vec<String>> {
    let mut switched = Vec::new();
    old.validate(
        prior.plan.checked(),
        current.service_roles(),
        true,
        diagnostic,
    )?;
    for (alias, provider) in &old.config.providers {
        let installed = active.provider(alias.as_str())?;
        if !same_service(installed, provider) {
            return Err(Error::Denied);
        }
        for (name, grant) in &provider.operations {
            let present = installed.operations.get(name).ok_or(Error::Denied)?;
            if grant.reconciliation_role != present.reconciliation_role
                || grant.role != present.role
                || grant.profile != present.profile
            {
                return Err(Error::Denied);
            }
            let account = |grant: &Grant| {
                let client = grant.private_key_jwt.as_ref();
                (
                    grant.token_ref.clone(),
                    client.map(|c| (c.token_endpoint.clone(), c.client_id_ref.clone())),
                )
            };
            let switches = grant.token_ref.is_some() && present.private_key_jwt.is_some()
                || grant.private_key_jwt.is_some() && present.token_ref.is_some();
            if switches {
                let operation = format!("{alias}.{name}");
                if !active
                    .config
                    .same_connection(&old.config, alias.as_str(), name.as_str())
                {
                    return Err(active.refuse_switch(&operation, SwitchProblem::OtherChange));
                }
                switched.push(operation);
            } else if account(grant) != account(present) {
                return Err(active.refuse_credential(alias.as_str(), name.as_str()));
            }
        }
    }
    for process in prior.plan.checked().processes.values() {
        for step in process.steps.values().filter(|s| {
            matches!(
                s.kind,
                registry_flow_core::Kind::Service | registry_flow_core::Kind::User
            )
        }) {
            let op = prior
                .plan
                .checked()
                .operation(step)
                .ok_or(Error::Incompatible)?;
            let (alias, name) = step.reference.split_once('.').ok_or(Error::Incompatible)?;
            let now = current
                .plan
                .checked()
                .contracts
                .get(alias)
                .and_then(|p| p.operations.get(name))
                .and_then(|ops| ops.iter().find(|item| item.settings == op.settings))
                .ok_or(Error::Denied)?;
            if op.activity != now.activity
                || op.purpose != now.purpose
                || op.recipient != now.recipient
            {
                return Err(Error::Denied);
            }
            let installed = active.grant(&step.reference)?;
            let original = old.grant(&step.reference)?;
            if installed.direct() || original.direct() {
                // An earlier request keeps its mapping, but cannot recover
                // through a superseded method, destination or file grant.
                // The rules for reaching the partner are not part of this.
                if !installed.direct()
                    || !original.direct()
                    || serde_json::to_value(&installed.selection(now)?.direct_http)?
                        != serde_json::to_value(&original.selection(op)?.direct_http)?
                {
                    return Err(Error::Denied);
                }
            } else if installed.variants.is_some() {
                installed.selection(now)?;
            }
        }
    }
    Ok(switched)
}

/// An earlier run refuses every Evidence key that any loaded installation
/// lists as revoked. The active one alone decides for a new run.
fn share_revoked_keys(active: &Site, earlier: &mut [Site]) {
    let revoked = earlier
        .iter()
        .chain([active])
        .flat_map(Site::evidence)
        .flat_map(crate::evidence::Config::revoked_keys)
        .collect();
    for site in earlier {
        site.revoke(&revoked);
    }
}

/// Keep what the requests of an earlier deployment say and connect under the
/// rules of the active one.
#[cfg(test)]
fn carry(
    active: &Site,
    mut old: Site,
    current: &Runtime,
    prior: &Runtime,
    database: Option<&Database>,
) -> Result<BoundOwner> {
    check_prior(active, &old, current, prior, &mut None)?;
    old.adopt_credentials(active);
    old.follow(active)?;
    let mut bound = old.bind(prior, database, Deployment::Prior, &mut None)?;
    bound.prior = Some(Box::new(old));
    Ok(bound)
}

pub async fn run_with_prior(
    cli: Cli,
    installation: &Path,
    prior_installations: &[PathBuf],
) -> Result<Value> {
    run_with_prior_diagnostic(cli, installation, prior_installations, &mut None).await
}

/// Keep installation diagnostics on the operator CLI, outside runtime errors
/// that may also reach HTTP clients or durable activity results.
pub async fn run_with_prior_diagnostic(
    cli: Cli,
    installation: &Path,
    prior_installations: &[PathBuf],
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Value> {
    *diagnostic = None;
    let posture = declared(cli.posture.as_deref()).map_err(|_invalid_posture| Error::Invalid)?;
    let dispatch = Arc::new(Dispatch {
        site: Site::load(installation, posture, diagnostic)?,
        by_revision: OnceLock::new(),
        checks: Default::default(),
    });
    let result = run_installed(cli, posture, &dispatch, prior_installations, diagnostic).await;
    if result.is_err() && diagnostic.is_none() {
        *diagnostic = dispatch.site.refusal.get().cloned();
    }
    result
}

/// Ask every owner that `serve` would use, once, and change nothing.
pub async fn doctor(
    posture: Option<String>,
    runtime: PathBuf,
    prior: Vec<PathBuf>,
    installation: &Path,
    prior_installations: &[PathBuf],
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Report> {
    *diagnostic = None;
    let declared = declared(posture.as_deref()).map_err(|_invalid_posture| Error::Invalid)?;
    let dispatch = Arc::new(Dispatch {
        site: Site::load(installation, declared, diagnostic)?,
        by_revision: OnceLock::new(),
        checks: Default::default(),
    });
    let mut cli = Cli {
        posture,
        runtime,
        command: Operation::Serve { prior },
    };
    let bound = bind_all(
        &mut cli,
        declared,
        &dispatch,
        prior_installations,
        diagnostic,
    )
    .await;
    if bound.is_err() && diagnostic.is_none() {
        *diagnostic = dispatch.site.refusal.get().cloned();
    }
    bound?;
    Ok(dispatch.examine().await)
}

async fn run_installed(
    mut cli: Cli,
    posture: DeclaredPosture,
    dispatch: &Arc<Dispatch>,
    prior_installations: &[PathBuf],
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Value> {
    let (runtime, previous, database) =
        bind_all(&mut cli, posture, dispatch, prior_installations, diagnostic).await?;
    let proposed = proposes(&cli.command);
    if proposed || matches!(cli.command, Operation::Serve { .. }) {
        if let Err((error, problem)) = dispatch.refusal(proposed).await {
            *diagnostic = problem;
            return Err(error);
        }
    }
    if let (Operation::Serve { .. }, Some(database)) = (&cli.command, database) {
        database.verify_migrations(runtime.migrations()).await?;
        runtime.serve(database, previous, diagnostic).await?;
        return Ok(serde_json::json!({"stopped": true}));
    }
    let note = if matches!(cli.command, Operation::Plan { .. }) {
        dispatch
            .site
            .unnamed_sign_in_issuers(runtime.plan.checked())?
    } else {
        None
    };
    let mut report = run_loaded(cli.command, runtime, previous, diagnostic).await?;
    if let Some(note) = note {
        // The approved digest covers the installation, which already has the
        // lists by their digests. This only explains them.
        report["recipientsWithoutSignInIssuer"] = note;
    }
    Ok(report)
}

fn proposes(command: &Operation) -> bool {
    matches!(command, Operation::Plan { .. } | Operation::Apply { .. })
}

/// Give each step of the present and the earlier versions its owner. No owner
/// is asked, except that an earlier credential must be the same account.
async fn bind_all(
    cli: &mut Cli,
    posture: DeclaredPosture,
    dispatch: &Arc<Dispatch>,
    prior_installations: &[PathBuf],
    diagnostic: &mut Option<Diagnostic>,
) -> Result<(Runtime, Vec<Arc<dyn Plan>>, Option<Database>)> {
    let runtime = dispatch
        .site
        .load_runtime(
            &cli.runtime,
            cli.posture.as_deref(),
            dispatch.clone(),
            diagnostic,
        )?
        .with_installation_posture(dispatch.site.report.clone());
    // The handoff journal and runtime share a single verified pool when
    // serving. A prior version can never choose a separate journal.
    let database = if dispatch.site.config.documents.is_none()
        && dispatch.site.config.publication.is_none()
        && !dispatch
            .site
            .config
            .providers
            .values()
            .flat_map(|p| p.operations.values())
            .filter_map(|g| g.variants.as_deref())
            .flatten()
            .any(|v| v.delivery.is_some())
    {
        None
    } else if matches!(cli.command, Operation::Serve { .. }) {
        Some(runtime.database_with_diagnostic(false, diagnostic).await?)
    } else {
        Some(runtime.provider_database(diagnostic).await?)
    };
    let mut owners = BTreeMap::new();
    let proposed = proposes(&cli.command);
    let revision = runtime.plan.package().binding_revision()?;
    // Per version, the operations that signed in differently from now.
    let mut switched = BTreeMap::from([(revision.clone(), Vec::new())]);
    let mut earlier_tokens = Vec::new();
    owners.insert(
        revision,
        dispatch
            .site
            .bind(
                &runtime,
                database.as_ref(),
                if proposed {
                    Deployment::Proposed
                } else {
                    Deployment::Current
                },
                diagnostic,
            )
            .inspect_err(|_| {
                if let Some(problem) = dispatch.site.limit_problem(runtime.plan.checked()) {
                    *diagnostic = Some(problem);
                }
            })?,
    );
    let mut previous: Vec<Arc<dyn Plan>> = Vec::new();
    let paths = cli.command.take_prior();
    if !prior_installations.is_empty() && prior_installations.len() != paths.len() {
        return Err(Error::Invalid);
    }
    let mut earlier = Vec::new();
    let mut resolvers = Vec::new();
    for path in prior_installations {
        let mut site = Site::load(path, posture, diagnostic)?;
        resolvers.push(std::mem::replace(
            &mut site.resolver,
            dispatch.site.resolver.clone(),
        ));
        site.config.follow_sign_in_issuers(&dispatch.site.config);
        earlier.push(site);
    }
    share_revoked_keys(&dispatch.site, &mut earlier);
    let mut earlier = earlier.into_iter();
    let mut resolvers = resolvers.into_iter();
    for path in paths {
        let mut old = earlier.next();
        let own = resolvers.next();
        let site = old.as_ref().unwrap_or(&dispatch.site);
        let prior =
            site.load_runtime(&path, cli.posture.as_deref(), dispatch.clone(), diagnostic)?;
        let revision = prior.plan.package().binding_revision()?;
        let moved = if let Some(site) = &old {
            check_prior(&dispatch.site, site, &runtime, &prior, diagnostic)?
        } else {
            dispatch.site.validate(
                prior.plan.checked(),
                runtime.service_roles(),
                true,
                diagnostic,
            )?;
            Vec::new()
        };
        if owners.contains_key(&revision) {
            // An identical copy of an installation that is already bound.
            continue;
        }
        if let (Some(site), Some(own)) = (&mut old, &own) {
            for operation in moved.iter().filter(|_| proposed) {
                earlier_tokens.push((operation.clone(), site.token_from(operation, own)?));
            }
            switched.insert(revision.clone(), moved);
            site.adopt_credentials(&dispatch.site);
            site.follow(&dispatch.site)?;
        }
        let site = old.as_ref().unwrap_or(&dispatch.site);
        let bound = site.bind(&prior, database.as_ref(), Deployment::Prior, diagnostic);
        if bound.is_err() && diagnostic.is_none() {
            *diagnostic = site.refusal.get().cloned().or_else(|| site.key_problem());
        }
        let mut bound = bound?;
        bound.prior = old.map(Box::new);
        owners.insert(revision, bound);
        previous.push(prior.plan);
    }
    if !earlier_tokens.is_empty() {
        let ledger = runtime.database_with_diagnostic(false, diagnostic).await?;
        let active = ledger.active_binding_revision().await?;
        // The earlier credential is needed until the approval, and not
        // afterwards: `apply` of the active version has compared the accounts
        // of every operation that signs in there as it does now.
        let approved = active.and_then(|revision| switched.remove(&revision));
        for (operation, token) in earlier_tokens {
            if approved
                .as_ref()
                .is_none_or(|moved| moved.contains(&operation))
            {
                dispatch.site.same_account(token, &operation).await?;
            }
        }
    }
    dispatch
        .by_revision
        .set(owners)
        .map_err(|_already_installed| Error::Invalid)?;
    Ok((runtime, previous, database))
}
