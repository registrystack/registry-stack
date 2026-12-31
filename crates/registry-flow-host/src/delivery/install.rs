// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_flow_core::{
    recovery::{
        access_hours, called, delivery_issue, from_the_list, names_an_office, opens_for_applicant,
        same_names, step_issue, APPLICANT, MAXIMUM_VALUES,
    },
    Step,
};

fn exact<K: Ord + AsRef<str>, V>(map: &BTreeMap<K, V>, expected: &[&str]) -> Result<()> {
    require(map.len() == expected.len() && map.keys().all(|name| expected.contains(&name.as_ref())))
}

/// The rules that the check has already explained to the author. The host
/// asks them again about the package that it received.
fn fits(config: &Config, ctx: &Context<'_>) -> bool {
    check_operation(config, ctx.operation).is_ok()
        && step_issue(ctx.plan, ctx.process, ctx.step).is_none()
        && !config.misses_the_address(ctx.operation, ctx.step)
}

fn transport(channel: &Channel) -> Transport {
    match channel {
        Channel::Smtp => Transport::Smtp,
        Channel::Email => Transport::Email,
        Channel::Sms => Transport::Sms,
        Channel::SmsReports => Transport::SmsReports,
    }
}

/// Whether the installed package itself writes the address, or the name of an
/// office, in the step. A value that the run brings never counts as fixed, even
/// if a script always returns the same address. Neither does an entry of the
/// operator's list for one person.
pub(super) fn fixed_recipient(step: &registry_flow_core::Step, op: &Operation) -> bool {
    !from_the_list(op) && matches!(step.inputs.get("to"), Some(Mapping::Value(_)))
}

/// What an installation can say about a document or a message without a plan,
/// an owner or its protected list.
pub(crate) fn check_operation(config: &Config, op: &Operation) -> Result<()> {
    let (data, reserved) = match config {
        Config::Store { .. } if op.activity == Activity::StoreDocument => {
            return require(delivery_issue(op, op.purpose.as_str()).is_none());
        }
        Config::Grant { .. } if op.activity == Activity::GrantDocumentAccess => {
            require(config.reader_problem(op).is_none())?;
            return require(delivery_issue(op, op.purpose.as_str()).is_none());
        }
        Config::Render { data, .. } if op.activity == Activity::RenderDocument => {
            (data, ("issuedAt", Type::Instant))
        }
        Config::Message { data, .. } if from_the_list(op) => {
            (data, ("application", Type::Reference))
        }
        Config::Message { data, .. } if op.activity == Activity::SendMessage => {
            (data, ("to", Type::String))
        }
        _ => return Err(Error::Incompatible),
    };
    require(delivery_issue(op, op.purpose.as_str()).is_none())?;
    inputs(op, &[reserved], Some(&named(op, data)?))
}

/// Say what to install or to add when a delivery step cannot start: its owner
/// is too old, or its directory does not say where the person signs in.
pub(crate) fn preflight_problem(
    step: &Step,
    op: &Operation,
    error: &Error,
) -> Option<registry_platform_yaml::Diagnostic> {
    let (alias, name) = step.reference.split_once('.')?;
    let step = called(step);
    let (message, fix) = match op.activity {
        Activity::StoreDocument => (
            format!("The Document Store of \"{step}\" cannot close a request for ever, so a cancelled run could still store a document or give access."),
            "Install the Document Store of the same release as this Flow host, then run the command again.",
        ),
        Activity::GrantDocumentAccess | Activity::SendMessage => (
            format!("A row in the directory of \"{step}\" lacks recipientIssuer, the issuer of the recipient's access token."),
            "Add recipientIssuer to every row of this selector, exactly as the access token of that person states it in iss. Then write the digest of the file into entriesDigest.",
        ),
        _ => return None,
    };
    (*error == Error::Incompatible).then(|| {
        registry_platform_yaml::Diagnostic::error(
            error.to_string(),
            format!("/providers/{alias}/operations/{name}"),
            message,
            fix,
        )
    })
}

impl Config {
    /// What does not fit between the reader that the step names and the
    /// variant that gives the access: the fact and what to do.
    pub(crate) fn reader_problem(&self, op: &Operation) -> Option<(&'static str, &'static str)> {
        let Self::Grant {
            directory,
            document_role,
            ..
        } = self
        else {
            return None;
        };
        match (opens_for_applicant(op), directory) {
            (true, Some(_)) => Some((
                "gives access to the person who applied, and its variant lists other people.",
                "Remove directory from the variant.",
            )),
            (false, None) => Some((
                "names a selector, and its variant does not say who that is.",
                "Add directory to the variant, or write the selector initiator for the person who applied.",
            )),
            _ if document_role.is_none() => Some((
                "gives access to a stored document, and its variant does not say from which step.",
                "Write in documentRole the origin group of document and version.",
            )),
            _ => None,
        }
    }

    /// Notifications reports a delivery on one transport only.
    pub(crate) fn lacks_reports(&self, op: &Operation) -> bool {
        matches!(self, Self::Message { transport, .. } if !matches!(transport, Channel::SmsReports))
            && op
                .settings
                .get("evidence")
                .is_some_and(|e| e == "delivered")
    }

    /// The step writes an address that this transport cannot reach, so every run
    /// would end without a message.
    pub(crate) fn misses_the_address(
        &self,
        op: &Operation,
        step: &registry_flow_core::Step,
    ) -> bool {
        let (Self::Message { transport, .. }, Some(Mapping::Value(to))) =
            (self, step.inputs.get("to"))
        else {
            return false;
        };
        !from_the_list(op)
            && !names_an_office(to)
            && directory::recipient(Some(to), self::transport(transport)).is_err()
    }

    pub(crate) fn fills_every_value(&self, op: &Operation) -> bool {
        let (Self::Render { data, .. } | Self::Message { data, .. }) = self else {
            return true;
        };
        let given: BTreeSet<_> = data.values().map(ExternalId::as_str).collect();
        data.is_empty() || same_names(op).map(String::as_str).eq(given)
    }
}

/// Without `data`, the step and the template use the same names.
pub(super) fn named(op: &Operation, data: &Projection) -> Result<Projection> {
    if !data.is_empty() {
        return Ok(data.clone());
    }
    same_names(op)
        .map(|name| {
            let name = ExternalId::new(name).map_err(|_invalid_template_field| Error::Invalid)?;
            Ok((name.clone(), name))
        })
        .collect()
}

fn outputs(op: &Operation, fields: &[(&str, Type)], statuses: &[&str]) -> Result<()> {
    require(op.outputs.len() == fields.len() + 1)?;
    let status = op.outputs.get("status").ok_or(Error::Incompatible)?;
    require(
        status.kind == Type::Code
            && status.basis == Basis::Confirmed
            && !status.optional
            && statuses.len() == status.codes.len()
            && status.codes.iter().all(|s| statuses.contains(&s.as_str())),
    )?;
    for (name, kind) in fields {
        let field = op.outputs.get(*name).ok_or(Error::Incompatible)?;
        require(field.kind == *kind && !field.optional && field.basis == Basis::Confirmed)?;
        if op.activity == Activity::StoreDocument {
            require(field.on.len() == 1 && field.on[0].as_str() == "ready")?;
        } else {
            require(field.on.is_empty())?;
        }
    }
    Ok(())
}

fn inputs(op: &Operation, required: &[(&str, Type)], data: Option<&Projection>) -> Result<()> {
    let mut names = BTreeSet::new();
    for (name, kind) in required {
        require(
            names.insert(*name)
                && op
                    .inputs
                    .get(*name)
                    .is_some_and(|field| field.kind == *kind),
        )?;
    }
    if let Some(fields) = data {
        require(fields.len() <= MAXIMUM_VALUES)?;
        for (key, input) in fields {
            let name = key.as_str();
            require(
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    && names.insert(input.as_str()),
            )?;
            let field = op.inputs.get(input.as_str()).ok_or(Error::Incompatible)?;
            // Collections are closed and bounded by the checked provider.
            if serde_json::to_value(field.kind)? == "collection" {
                let schema = serde_json::to_value(field)?;
                require(
                    schema["identity"].as_str().is_some_and(|id| {
                        schema["items"][id]["type"] == "reference"
                            && schema["items"][id]["basis"] == "confirmed"
                    }) && schema["maximumItems"].as_u64().is_some_and(|n| n > 0)
                        && schema["maximumBytes"]
                            .as_u64()
                            .is_some_and(|n| n <= 1_048_576),
                )?;
            }
        }
    }
    require(
        names.len() == op.inputs.len()
            && (data.is_some()
                || op.inputs.iter().all(|(key, f)| {
                    !f.optional
                        && !f.constant
                        && f.basis != Basis::Proposed
                        && op.origins.contains_key(key)
                })),
    )
}

impl Source {
    pub(super) fn new(ctx: &Context<'_>, role: &LocalId, activity: &[Activity]) -> Result<Self> {
        let mut sources = BTreeSet::new();
        let mut fields = BTreeMap::new();
        let mut required_fields = BTreeSet::new();
        for (key, origin) in &ctx.operation.origins {
            if origin.group != *role {
                continue;
            }
            let Some(Mapping::From(path)) = ctx.step.inputs.get(key) else {
                return Err(Error::Incompatible);
            };
            let (step, field) = ctx
                .process
                .direct_source(path)
                .and_then(|path| path.split_once('.'))
                .ok_or(Error::Incompatible)?;
            require(field == origin.field)?;
            fields.insert(key.clone(), field.to_string());
            sources.insert(step);
        }
        for (origin, path) in ctx
            .operation
            .requires
            .iter()
            .zip(ctx.step.evidence_sources())
        {
            if origin.group != *role {
                continue;
            }
            let (step, field) = ctx
                .process
                .direct_source(path)
                .and_then(|path| path.split_once('.'))
                .ok_or(Error::Incompatible)?;
            require(field == origin.field)?;
            required_fields.insert(field.to_owned());
            sources.insert(step);
        }
        require(sources.len() == 1)?;
        let step = ctx
            .process
            .steps
            .get(*sources.first().ok_or(Error::Incompatible)?)
            .ok_or(Error::Incompatible)?;
        let op = ctx.plan.operation(step).ok_or(Error::Incompatible)?;
        require(activity.contains(&op.activity))?;
        Ok(Self {
            role: role.to_string(),
            step: step.id.clone(),
            operation: step.reference.clone(),
            fields,
            required_fields,
        })
    }

    fn mapped(&self, field: &str) -> bool {
        self.fields.get(field).is_some_and(|name| name == field)
    }
}

/// Follow the checked routes, including deadline branches. A known
/// outcome selects its own gateway exit. Future decisions stay open until
/// the last consumer settles or the run ends. Only exact render references,
/// including one-to-one projections, can name the same private content.
fn later_store(ctx: &Context<'_>, render: &str, outcome: &str) -> bool {
    let process = ctx.process;
    let field = format!("{render}.content");
    let status = format!("{}.status", ctx.step.id);
    let mut pending = vec![ctx.step.id.as_str()];
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let step = &process.steps[id];
        if id != ctx.step.id
            && matches!(step.inputs.get("content"), Some(Mapping::From(path))
                if process.direct_source(path) == Some(field.as_str()))
            && ctx
                .plan
                .operation(step)
                .is_some_and(|op| op.activity == Activity::StoreDocument)
        {
            return true;
        }
        if let Some(timer) = process.timers.get(id) {
            pending.push(&timer.id);
        }
        let routes = step.outgoing.iter().map(|edge| &process.routes[edge]);
        if let Some(selected) = routes.clone().find(|route| {
            route
                .condition
                .as_ref()
                .is_some_and(|c| c.field == status && c.code == outcome)
        }) {
            pending.push(&selected.target);
        } else {
            for route in routes {
                if route.condition.as_ref().is_none_or(|c| c.field != status) {
                    pending.push(&route.target);
                }
            }
        }
    }
    false
}

fn hours(s: &str) -> Result<u32> {
    // Document Store caps every policy at one year. Preflight checks the
    // selected policy's own maximum with the installed credential.
    access_hours(s).ok_or(Error::Invalid)
}

#[test]
fn grant_hours_use_the_document_store_year_and_canonical_decimal() {
    for accepted in [1, 720, 721, 8760] {
        assert_eq!(hours(&accepted.to_string()).unwrap(), accepted);
    }
    for refused in ["0", "01", "+1", "8761", "87600"] {
        assert!(matches!(hours(refused), Err(Error::Invalid)), "{refused}");
    }
}

#[test]
fn document_notice_expiry_must_fit_the_longest_notifications_payload_retention() {
    let access = |hours| {
        serde_json::from_value::<Access>(json!({
            "grantRole":"access","documentRole":"stored","custodian":"institution",
            "policy":{"id":"reports","version":"4","digest":format!("sha256:{}", "a".repeat(64))},
            "expiryHours":hours
        }))
    };
    assert!(access(720).is_ok());
    assert!(access(721).is_err());
}

impl Policy {
    fn open(
        &self,
        custodian: &ExternalId,
        scope: &Connection,
        ctx: &Context<'_>,
        hours: Option<u32>,
    ) -> Result<Store> {
        let client =
            DocumentsClient::new(DocumentsClientConfig::new(scope.endpoint.clone(), ctx.peer))
                .map_err(|_invalid_store_connection| Error::Incompatible)?;
        let policy = PolicyBinding {
            id: self.id.clone(),
            version: self.version.to_string(),
            digest: self.digest.clone(),
        };
        Store::independent(
            client,
            &scope.binding.destination,
            custodian.as_str(),
            policy,
            hours,
        )
        .map_err(failure)
    }
}

impl Config {
    fn task(&self, ctx: &Context<'_>) -> Result<Task> {
        let settings = &ctx.step.settings;
        let op = ctx.operation;
        let current = Connection {
            endpoint: ctx.endpoint.clone(),
            token: ctx.token.clone(),
            profile: ctx.profile.clone(),
            binding: ctx.binding.clone(),
        };
        use Type::{Instant, Reference};
        let v2 = ctx.plan.composition.is_some();
        match self {
            Self::Render {
                package_digest,
                data,
            } => {
                require(fits(self, ctx))?;
                let data = &named(op, data)?;
                let version = settings["version"]
                    .parse::<u32>()
                    .map_err(|_invalid_template_version| Error::Invalid)?;
                let template = DocumentTemplate::new(
                    &settings["documentType"],
                    version,
                    package_digest.as_str(),
                    &settings["locale"],
                    data.keys().map(ExternalId::as_str),
                )
                .map_err(failure)?;
                let client = DocumentGenerationClient::new(
                    DocumentGenerationClientConfig::new(ctx.endpoint.as_str()),
                    ctx.peer,
                )
                .map_err(|_invalid_render_connection| Error::Incompatible)?;
                Ok(Task::Render {
                    consumed: later_store(ctx, &ctx.step.id, "rendered"),
                    client,
                    template,
                    data: data.clone(),
                })
            }
            Self::Store {
                policy,
                custodian,
                content_role,
                file_field,
            } => {
                require(
                    (!v2 || fits(self, ctx))
                        && op.activity == Activity::StoreDocument
                        && ctx.binding.business_uniqueness
                        && ctx.binding.recovery_seconds <= 86400,
                )?;
                exact(settings, &["policy", "custodian"])?;
                require(
                    settings["policy"] == policy.id.as_str() && !settings["custodian"].is_empty(),
                )?;
                outputs(
                    op,
                    &[("document", Reference), ("version", Reference)],
                    &["ready", "rejected"],
                )?;
                let mut expected = vec![("application", Reference), ("content", Reference)];
                if op.inputs.contains_key("label") {
                    expected.push(("label", Type::String));
                }
                inputs(op, &expected, None)?;
                let (source, file) = if let Some(field) = file_field {
                    let source = Source::new(
                        ctx,
                        content_role,
                        &[Activity::AskAnOffice, Activity::RequestDecision],
                    )?;
                    let office = file::Office::new(ctx, &source, field)?;
                    (source, Some(Box::new(office)))
                } else {
                    let source = Source::new(ctx, content_role, &[Activity::RenderDocument])?;
                    require(source.mapped("content"))?;
                    (source, None)
                };
                let store = policy.open(custodian, &current, ctx, None)?;
                Ok(Task::Store {
                    reuse_after_ready: file.is_none() && later_store(ctx, &source.step, "ready"),
                    reuse_after_rejection: file.is_none()
                        && later_store(ctx, &source.step, "rejected"),
                    store,
                    source,
                    file,
                })
            }
            Self::Grant {
                policy,
                custodian,
                directory,
                document_role,
            } => {
                require(
                    (if v2 {
                        fits(self, ctx)
                    } else {
                        directory.is_some()
                    }) && op.activity == Activity::GrantDocumentAccess
                        && ctx.binding.business_uniqueness
                        && ctx.binding.recovery_seconds <= 86400,
                )?;
                exact(
                    settings,
                    &["policy", "selector", "expiryHours", "granteeKind"],
                )?;
                require(
                    settings["policy"] == policy.id.as_str() && settings["granteeKind"] == "human",
                )?;
                outputs(
                    op,
                    &[("grant", Reference), ("expiry", Instant)],
                    &["active"],
                )?;
                inputs(
                    op,
                    &[
                        ("application", Reference),
                        ("document", Reference),
                        ("version", Reference),
                    ],
                    None,
                )?;
                let store = policy.open(
                    custodian,
                    &current,
                    ctx,
                    Some(hours(&settings["expiryHours"])?),
                )?;
                let source = document_role
                    .as_ref()
                    .map(|role| Source::new(ctx, role, &[Activity::StoreDocument]))
                    .transpose()?;
                if let Some(source) = &source {
                    require(source.mapped("document") && source.mapped("version"))?;
                    let original = ctx
                        .connections
                        .get(&source.operation)
                        .ok_or(Error::Incompatible)?;
                    require(
                        original.endpoint == ctx.endpoint
                            && original.binding.destination == ctx.binding.destination
                            && original.binding.audience == ctx.binding.audience,
                    )?;
                }
                Ok(Task::Grant {
                    store,
                    directory: directory.clone(),
                    source,
                    check_grant_terms: ctx.proposed,
                })
            }
            Self::Message {
                directory,
                transport,
                data,
                access,
            } => {
                let listed = from_the_list(op);
                // Only a key that Notifications can close may be repeated.
                let settles = op.recovery.settlement.is_some();
                require((settles || !ctx.binding.business_uniqueness) && fits(self, ctx))?;
                let evidence = match settings["evidence"].as_str() {
                    "accepted" => Evidence::Accepted,
                    "delivered" => Evidence::Delivered,
                    _ => return Err(Error::Incompatible),
                };
                let data = &named(op, data)?;
                let notice = if check_message(self, op).is_ok() {
                    Some(Box::new(returns::Notice::new(ctx)?))
                } else {
                    require(!listed || ctx.plan.composition.is_none())?;
                    None
                };
                require(listed || access.is_none())?;
                // Omitting the access clause cannot turn an archive notice into
                // an independent message or expose another stored version.
                for field in data.values().filter(|_| listed) {
                    let Some(Mapping::From(path)) = ctx.step.inputs.get(field.as_str()) else {
                        return Err(Error::Incompatible);
                    };
                    let (step, _) = ctx
                        .process
                        .direct_source(path)
                        .and_then(|path| path.split_once('.'))
                        .ok_or(Error::Incompatible)?;
                    let prior = ctx.process.steps.get(step).ok_or(Error::Incompatible)?;
                    if let Some(operation) = ctx.plan.operation(prior) {
                        match operation.activity {
                            Activity::StoreDocument => {
                                require(access.is_some() && field.as_str() == "document")?
                            }
                            Activity::GrantDocumentAccess => return Err(Error::Denied),
                            _ => (),
                        }
                    }
                }
                let transport = self::transport(transport);
                let (kind, check) = if let Some(a) = access {
                    require(
                        evidence == Evidence::Delivered
                            && data.values().any(|name| name.as_str() == "document"),
                    )?;
                    let document = Source::new(ctx, &a.document_role, &[Activity::StoreDocument])?;
                    let grant = Source::new(ctx, &a.grant_role, &[Activity::GrantDocumentAccess])?;
                    require(document.mapped("document") && grant.role != document.role)?;
                    let prior = &ctx.process.steps[&grant.step];
                    require(
                        prior.settings.get("selector") == settings.get("selector")
                            // The list of addresses cannot know who applied.
                            && !(v2 && settings["selector"] == APPLICANT)
                            && prior.settings.get("expiryHours")
                                == Some(&a.expiry_hours.get().to_string()),
                    )?;
                    for key in ["document", "version"] {
                        require(
                            matches!(prior.inputs.get(key),Some(Mapping::From(path)) if ctx.process.direct_source(path)==Some(format!("{}.{key}",document.step).as_str())),
                        )?;
                    }
                    let connection = ctx
                        .connections
                        .get(&grant.operation)
                        .ok_or(Error::Incompatible)?
                        .clone();
                    let store = a.policy.open(
                        &a.custodian,
                        &connection,
                        ctx,
                        Some(a.expiry_hours.get()),
                    )?;
                    (
                        ResultKind::Ready,
                        Some(Box::new(GrantCheck {
                            document,
                            grant,
                            store,
                            connection,
                        })),
                    )
                } else {
                    (ResultKind::Independent, None)
                };
                let template = Template::new(
                    &settings["sender"],
                    &settings["template"],
                    &settings["version"],
                    &settings["locale"],
                    kind,
                    transport,
                    evidence,
                )
                .map_err(failure)?;
                let template = if fixed_recipient(ctx.step, op) {
                    template.to_fixed_recipient()
                } else {
                    template
                };
                let sender = Sender::new(
                    &ctx.binding.destination,
                    NotificationsClientConfig::new(ctx.endpoint.clone(), ctx.peer),
                )
                .map_err(failure)?;
                let to = match (ctx.step.inputs.get("to"), directory) {
                    (_, Some(list)) if listed => To::Entry(list.clone()),
                    (_, None) if listed => return Err(Error::Incompatible),
                    (Some(Mapping::Value(name)), list) if names_an_office(name) => {
                        To::Office(list.clone().ok_or(Error::Incompatible)?, name.to_string())
                    }
                    _ => To::Address,
                };
                Ok(Task::Message {
                    sender,
                    template,
                    to,
                    data: data.clone(),
                    access: check,
                    notice,
                    settles,
                    evidence,
                })
            }
        }
    }
}

pub(crate) fn install(config: &Config, ctx: Context<'_>) -> Result<Arc<dyn Owner>> {
    require(
        ctx.operation.settings == ctx.step.settings
            && !ctx.process.timers.contains_key(&ctx.step.id)
            && ctx.operation.requires.len() == ctx.step.evidence_sources().len()
            && ctx.operation.exclusive_key.is_none(),
    )?;
    let task = config.task(&ctx)?;
    let pin = digest(&(
        "flow-delivery-v2",
        &ctx.process.id,
        &ctx.step.id,
        &ctx.step.reference,
        ctx.operation,
        ctx.binding,
        &ctx.profile,
        ctx.endpoint.as_str(),
        config.pin_value()?,
    ))?;
    Ok(Arc::new(Delivery {
        process: ctx.process.id.clone(),
        step: ctx.step.id.clone(),
        operation: ctx.step.reference.clone(),
        fields: ctx.operation.inputs.clone(),
        settings: ctx.step.settings.clone(),
        binding: ctx.binding.clone(),
        pin,
        token: ctx.token,
        resolver: ctx.resolver,
        database: ctx.database.cloned(),
        task,
        v2: ctx.plan.composition.is_some(),
    }))
}
