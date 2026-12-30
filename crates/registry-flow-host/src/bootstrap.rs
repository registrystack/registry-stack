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
    runtime::{Providers, Runtime},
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
    collections::BTreeMap,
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
    /// Why this installation was refused, for the operator's command only.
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
            *diagnostic = cfg::deciding_diagnostic(report.diagnostics()).cloned();
            // Only the offline check prints the operator's full source path.
            if let Some(problem) = diagnostic {
                let file = path.file_name().unwrap_or_default().to_string_lossy();
                if let Some(source) = &mut problem.source {
                    source.file = file.to_string();
                }
                for related in &mut problem.related {
                    related.file = file.to_string();
                }
            }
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

    fn providers(&self, owner: Arc<dyn Owner>) -> Result<Providers> {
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
            self.config
                .version(&export)
                .map_err(|error| self.refuse_format(alias.as_str(), error))?;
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

    fn token(&self, operation: &str) -> Result<Arc<dyn TokenProvider>> {
        if let Some(account) = self.account(operation) {
            return Ok(Arc::new(account));
        }
        Ok(Arc::new(Credential {
            resolver: self.resolver.clone(),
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
    fn adopt_credentials(&mut self, active: &Site) {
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
    /// earlier installation. The token or client that follows it must be the
    /// same account. A token that has ended still names its account.
    async fn same_account(&self, earlier: &Site, operation: &str) -> Result<()> {
        let Ok(token) = earlier.token(operation)?.bearer_token().await else {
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
    ) -> Result<BoundOwner> {
        let package = runtime.plan.package();
        let checked = runtime.plan.checked();
        self.config
            .validate_deployment(
                checked,
                runtime.service_roles(),
                deployment == Deployment::Prior,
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
        let Some(step) = plan.processes.get(process).and_then(|p| p.steps.get(step)) else {
            return (error, None);
        };
        let missing = site.missing_token(&step.reference).await;
        let problem = match missing {
            Some(_) => None,
            None => self.reviewed_problem(site, step),
        };
        let error = if missing.is_some() {
            Error::NoToken
        } else {
            error
        };
        let problem = problem.unwrap_or_else(|| site.unusable(&step.reference, &error, missing));
        (error, Some(problem))
    }

    fn reviewed_problem(&self, site: &Site, step: &registry_flow_core::Step) -> Option<Diagnostic> {
        let plan = self.plan.checked();
        let variant = site
            .grant(&step.reference)
            .ok()?
            .selection(plan.operation(step)?)
            .ok()?;
        let mut problem = variant.human.as_ref()?.preflight_problem(&step.reference)?;
        problem.artifact = Some(site.envelope.kind.to_owned());
        problem.source = Some(registry_platform_yaml::Source {
            file: site.path.display().to_string(),
            line: None,
            column: None,
        });
        Some(problem)
    }
}

/// Whether the worker takes this answer to a first dispatch as proof that its
/// owner has nothing. It speaks for one try alone. An owner may take a request
/// and then deny the account a further call of the same try, so after a denial
/// such an answer proves nothing.
fn counts_as_unsent(answer: &Observation) -> bool {
    matches!(
        answer,
        Observation::NotDispatched
            | Observation::Refused
            | Observation::OtherAccount
            | Observation::ReturnUnavailable
    )
}

struct Dispatch {
    site: Site,
    by_revision: OnceLock<BTreeMap<String, BoundOwner>>,
}
impl Dispatch {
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
    async fn renewed(&self, request: &Invocation, since: Instant) -> Result<bool> {
        match self.site.account(&request.operation) {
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

    async fn access(&self, request: &Invocation) -> Result<()> {
        let (owner, selected) = self.owner(request)?;
        self.site.signed_in(&request.operation).await?;
        let since = Instant::now();
        match owner.access(&selected).await {
            Err(Error::Denied) if self.renewed(request, since).await? => {
                owner.access(&selected).await
            }
            answer => answer,
        }
    }

    async fn permits(&self, request: &Invocation) -> bool {
        match self.owner(request) {
            Ok((owner, selected)) => owner.permits(&selected).await,
            Err(_no_verified_owner) => false,
        }
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        let (owner, selected) = self.owner(request)?;
        owner.prepare(&selected).await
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
                    if crate::evidence::require_dependencies(
                        bound.plan.checked(),
                        &selected,
                        chrono::Utc::now(),
                    )
                    .is_err()
                    {
                        return Observation::Invalid;
                    }
                }
                let since = Instant::now();
                let answer = owner.observe(&selected, mode, accepted).await;
                if !matches!(answer, Observation::Denied | Observation::Refused) {
                    return answer;
                }
                match self.renewed(request, since).await {
                    _ if !self.repeatable(request, mode) => answer,
                    Ok(true) => {
                        let again = owner.observe(&selected, mode, accepted).await;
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
                        let v2 = self.bound(request).is_some_and(|bound| bound.v2);
                        crate::known_to_format(v2, Observation::NotDispatched)
                    }
                    Err(_no_fresh_token) => Observation::Unknown,
                }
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

/// A prior deployment retains its checked exports, never an old grant.
/// Require today's same identities, recipients, routes and operation access.
/// The answer names each operation that goes from a token to a client of the
/// host, or back. Before an approval, `Site::same_account` must confirm each of them.
fn check_prior(
    active: &Site,
    old: &Site,
    current: &Runtime,
    prior: &Runtime,
) -> Result<Vec<String>> {
    let mut switched = Vec::new();
    old.config
        .validate_deployment(prior.plan.checked(), current.service_roles(), true)?;
    for (alias, provider) in &old.config.providers {
        let installed = active.provider(alias.as_str())?;
        if installed.provider != provider.provider
            || installed.audience != provider.audience
            || installed.endpoint.as_ref().map(|u| u.to_url())
                != provider.endpoint.as_ref().map(|u| u.to_url())
        {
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
    });
    let result = run_installed(cli, posture, &dispatch, prior_installations, diagnostic).await;
    if result.is_err() && diagnostic.is_none() {
        *diagnostic = dispatch.site.refusal.get().cloned();
    }
    result
}

async fn run_installed(
    mut cli: Cli,
    posture: DeclaredPosture,
    dispatch: &Arc<Dispatch>,
    prior_installations: &[PathBuf],
    diagnostic: &mut Option<Diagnostic>,
) -> Result<Value> {
    let load = |path: &Path| {
        Runtime::load(
            path,
            cli.posture.as_deref(),
            dispatch.site.providers(dispatch.clone())?,
        )
    };
    let runtime = load(&cli.runtime)?.with_installation_posture(dispatch.site.report.clone());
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
        Some(runtime.database(false).await?)
    } else {
        Some(runtime.provider_database().await?)
    };
    let mut owners = BTreeMap::new();
    let proposed = matches!(
        cli.command,
        Operation::Plan { .. } | Operation::Apply { .. }
    );
    owners.insert(
        runtime.plan.package().binding_revision()?,
        dispatch.site.bind(
            &runtime,
            database.as_ref(),
            if proposed {
                Deployment::Proposed
            } else {
                Deployment::Current
            },
        )?,
    );
    let mut previous: Vec<Arc<dyn Plan>> = Vec::new();
    let paths = cli.command.take_prior();
    if !prior_installations.is_empty() && prior_installations.len() != paths.len() {
        return Err(Error::Invalid);
    }
    for (i, path) in paths.into_iter().enumerate() {
        let mut old = prior_installations
            .get(i)
            .map(|p| Site::load(p, posture, diagnostic))
            .transpose()?;
        if let Some(site) = &mut old {
            site.resolver = dispatch.site.resolver.clone();
            site.accounts = dispatch.site.accounts.clone();
        }
        let site = old.as_ref().unwrap_or(&dispatch.site);
        let prior = Runtime::load(
            &path,
            cli.posture.as_deref(),
            site.providers(dispatch.clone())?,
        )?;
        if let Some(site) = &mut old {
            let switched = check_prior(&dispatch.site, site, &runtime, &prior)?;
            if proposed {
                // The earlier credential is needed until the approval, and not
                // afterwards. Each request then compares its own account.
                for operation in &switched {
                    dispatch.site.same_account(site, operation).await?;
                }
            }
            site.adopt_credentials(&dispatch.site);
        } else {
            dispatch.site.config.validate_deployment(
                prior.plan.checked(),
                runtime.service_roles(),
                true,
            )?;
        }
        let site = old.as_ref().unwrap_or(&dispatch.site);
        let revision = prior.plan.package().binding_revision()?;
        let mut bound = site
            .bind(&prior, database.as_ref(), Deployment::Prior)
            .inspect_err(|_error| *diagnostic = site.refusal.get().cloned())?;
        bound.prior = old.map(Box::new);
        if owners.insert(revision, bound).is_some() {
            return Err(Error::Incompatible);
        }
        previous.push(prior.plan);
    }
    if proposed || matches!(cli.command, Operation::Serve { .. }) {
        for bound in owners.values() {
            if let Err((process, step, error)) = bound.owner.preflight_components().await {
                let (error, problem) = bound
                    .preflight_problem(&dispatch.site, process, step, error)
                    .await;
                *diagnostic = problem;
                return Err(error);
            }
        }
    }
    dispatch
        .by_revision
        .set(owners)
        .map_err(|_already_installed| Error::Invalid)?;
    if let (Operation::Serve { .. }, Some(database)) = (&cli.command, database) {
        database.verify_migrations(runtime.migrations()).await?;
        runtime.serve(database, previous).await?;
        return Ok(serde_json::json!({"stopped": true}));
    }
    run_loaded(cli.command, runtime, previous).await
}
