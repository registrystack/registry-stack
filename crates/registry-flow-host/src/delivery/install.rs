// SPDX-License-Identifier: Apache-2.0
use super::*;

fn exact<K: Ord + AsRef<str>, V>(map: &BTreeMap<K, V>, expected: &[&str]) -> Result<()> {
    require(map.len() == expected.len() && map.keys().all(|name| expected.contains(&name.as_ref())))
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
        require(!fields.is_empty() && fields.len() <= 64)?;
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
                    op.activity == Activity::RenderDocument
                        && schema["identity"].as_str().is_some_and(|id| {
                            schema["items"][id]["type"] == "reference"
                                && schema["items"][id]["basis"] == "confirmed"
                        })
                        && schema["maximumItems"].as_u64().is_some_and(|n| n > 0)
                        && schema["maximumBytes"]
                            .as_u64()
                            .is_some_and(|n| n <= 1_048_576),
                )?;
            }
        }
    }
    require(
        names.len() == op.inputs.len()
            && op.inputs.iter().all(|(key, f)| {
                !f.optional
                    && !f.constant
                    && f.basis != Basis::Proposed
                    && op.origins.contains_key(key)
            }),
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
        // Only a gateway that compares nothing but this status is decided.
        let decided = process.switch(step) == Some(status.as_str());
        if let Some(selected) = routes.clone().find(|route| {
            decided
                && route
                    .condition
                    .as_ref()
                    .is_some_and(|c| c.code_case() == Some((status.as_str(), outcome)))
        }) {
            pending.push(&selected.target);
        } else {
            for route in routes {
                if !decided || route.condition.is_none() {
                    pending.push(&route.target);
                }
            }
        }
    }
    false
}

fn hours(s: &str) -> Result<u32> {
    let n = s
        .parse::<u32>()
        .map_err(|_invalid_expiry_hours| Error::Invalid)?;
    // Document Store caps every policy at one year. Preflight checks the
    // selected policy's own maximum with the installed credential.
    require((1..=8_760).contains(&n) && n.to_string() == s)?;
    Ok(n)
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
        match self {
            Self::Render {
                package_digest,
                data,
            } => {
                require(op.activity == Activity::RenderDocument)?;
                exact(settings, &["documentType", "template", "version", "locale"])?;
                outputs(
                    op,
                    &[
                        ("content", Reference),
                        ("digest", Type::String),
                        ("length", Type::Integer),
                        ("mediaType", Type::Code),
                    ],
                    &["rendered"],
                )?;
                require(
                    op.outputs["mediaType"].codes.len() == 1
                        && op.outputs["mediaType"].codes[0].as_str() == "pdf",
                )?;
                inputs(op, &[("issuedAt", Instant)], Some(data))?;
                let version = settings["version"]
                    .parse::<u32>()
                    .map_err(|_invalid_template_version| Error::Invalid)?;
                require(
                    version.to_string() == settings["version"]
                        && settings["template"] == settings["documentType"],
                )?;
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
                    op.activity == Activity::StoreDocument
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
                    op.activity == Activity::GrantDocumentAccess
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
                require(op.activity == Activity::SendMessage && !ctx.binding.business_uniqueness)?;
                exact(
                    settings,
                    &[
                        "sender", "template", "version", "locale", "evidence", "selector",
                    ],
                )?;
                let (evidence, statuses): (Evidence, &[&str]) = match settings["evidence"].as_str()
                {
                    "accepted" => (Evidence::Accepted, &["accepted"]),
                    "delivered" => (
                        Evidence::Delivered,
                        &["delivered", "failed", "delivery-expired", "cancelled"],
                    ),
                    _ => return Err(Error::Incompatible),
                };
                outputs(op, &[("message", Reference)], statuses)?;
                inputs(op, &[("application", Reference)], Some(data))?;
                let notice = if op.recovery.settlement.is_some() {
                    check_message(self, op)?;
                    Some(Box::new(returns::Notice::new(ctx)?))
                } else {
                    None
                };
                // Omitting the access clause cannot turn an archive notice into
                // an independent message or expose another stored version.
                for field in data.values() {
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
                            Activity::RequestDecision
                                if ctx.plan.composition.is_some()
                                    && operation.outputs["status"]
                                        .codes
                                        .iter()
                                        .any(|c| c.as_str() == "changes-requested") =>
                            {
                                require(matches!(
                                    notice.as_deref(),
                                    Some(returns::Notice::Correction(_))
                                ))?
                            }
                            _ => (),
                        }
                    }
                }
                let transport = match transport {
                    Channel::Smtp => Transport::Smtp,
                    Channel::Email => Transport::Email,
                    Channel::Sms => Transport::Sms,
                    Channel::SmsReports => Transport::SmsReports,
                };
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
                let sender = Sender::new(
                    &ctx.binding.destination,
                    NotificationsClientConfig::new(ctx.endpoint.clone(), ctx.peer),
                )
                .map_err(failure)?;
                Ok(Task::Message {
                    sender,
                    template,
                    directory: directory.clone(),
                    data: data.clone(),
                    access: check,
                    notice,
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
    }))
}
