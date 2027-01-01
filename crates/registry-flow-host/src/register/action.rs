// SPDX-License-Identifier: Apache-2.0
//! Freeze one client-built command, including every opaque compare-and-swap
//! condition. Receipt observation can only inspect that original command.
use super::{
    refusal::{Refusal, SendError},
    *,
};
use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegActionMode, BRegActionSettlement,
    BRegActionTargetConditionsRequest, BRegIdempotencyKey, BRegPreparedAction, BRegProblemCode,
    TransportKind,
};

#[cfg(test)]
mod tests;

fn refused(mode: Mode, status: Option<u16>, code: Option<BRegProblemCode>) -> bool {
    mode == Mode::Dispatch
        && status == Some(412)
        && code == Some(BRegProblemCode::PreconditionFailed)
}

/// What a 401 or 403 to the invocation proves. A page of something in between
/// does not say what became of the request.
fn denied_write(
    mode: Mode,
    status: Option<u16>,
    code: Option<BRegProblemCode>,
) -> Option<Observation> {
    (mode == Mode::Dispatch && matches!(status, Some(401 | 403))).then(|| {
        match (not_allowed(status, code), status) {
            (true, Some(401)) => crate::sign_in_refused(Observation::Refused),
            (true, _) => Observation::Refused,
            (false, _) => Observation::Unknown,
        }
    })
}

#[tokio::test]
async fn only_the_register_says_that_it_did_not_allow_an_action() {
    let missing_right = Some(BRegProblemCode::ProfileNotAuthorized);
    let denied = |status, code| denied_write(Mode::Dispatch, Some(status), code);
    for (status, code) in [
        (403, missing_right),
        (401, Some(BRegProblemCode::AuthenticationRefused)),
    ] {
        let (answer, sign_in) = crate::judged(async { denied(status, code).unwrap() }).await;
        assert!(matches!(answer, Observation::Refused));
        assert_eq!(sign_in, status == 401);
    }
    // A code of another status, and an answer without any.
    assert!(matches!(
        denied(401, missing_right),
        Some(Observation::Unknown)
    ));
    assert!(matches!(denied(403, None), Some(Observation::Unknown)));
    assert!(denied(404, None).is_none());
    // A lookup that is denied leaves open what the invocation before it did.
    for mode in [Mode::Lookup, Mode::Close] {
        assert!(denied_write(mode, Some(403), missing_right).is_none());
    }
}

/// The register read the action and said that it does not do it. Its public
/// code is the reason, and nothing of the record goes with it. A key that is
/// taken says nothing about what the register did under it.
fn declined(
    mode: Mode,
    status: Option<u16>,
    code: Option<BRegProblemCode>,
) -> Option<&'static str> {
    let read = mode == Mode::Dispatch && matches!(status, Some(400 | 409 | 412 | 422));
    code.filter(|code| read && *code != BRegProblemCode::IdempotencyConflict)
        .map(BRegProblemCode::code)
}

#[test]
fn only_a_named_refusal_of_a_send_is_the_answer_of_the_register() {
    let code = Some(BRegProblemCode::ActionRefused);
    assert_eq!(
        declined(Mode::Dispatch, Some(422), code),
        Some(BRegProblemCode::ActionRefused.code())
    );
    assert_eq!(declined(Mode::Dispatch, Some(422), None), None);
    let taken = Some(BRegProblemCode::IdempotencyConflict);
    assert_eq!(declined(Mode::Dispatch, Some(409), taken), None);
    for status in [None, Some(401), Some(403), Some(404), Some(429), Some(500)] {
        assert_eq!(declined(Mode::Dispatch, status, code), None);
    }
    for mode in [Mode::Lookup, Mode::Close] {
        assert_eq!(declined(mode, Some(422), code), None);
    }
}

// The client gets its token and its connection before it sends anything.
fn never_left(mode: Mode, error: &BaseRegistryClientError) -> bool {
    mode == Mode::Dispatch
        && match error {
            BaseRegistryClientError::Transport { kind } => *kind == TransportKind::Connect,
            BaseRegistryClientError::Token(missing) => {
                crate::no_token(*missing) == Error::Unavailable
            }
            _ => false,
        }
}

#[test]
fn only_a_missing_connection_or_token_proves_that_nothing_left() {
    use registry_platform_httputil::client::{OAuthErrorCode, TokenError};
    let error = |status| BaseRegistryClientError::Token(TokenError::Protocol { status });
    let transport = |kind| BaseRegistryClientError::Transport { kind };
    assert!(never_left(Mode::Dispatch, &error(503)));
    assert!(never_left(
        Mode::Dispatch,
        &transport(TransportKind::Connect)
    ));
    assert!(!never_left(Mode::Lookup, &error(503)));
    // Only a code of the issuer refuses.
    assert!(never_left(Mode::Dispatch, &error(401)));
    let refused = BaseRegistryClientError::Token(TokenError::Refused {
        code: OAuthErrorCode::InvalidClient,
    });
    assert!(!never_left(Mode::Dispatch, &refused));
    assert!(!never_left(
        Mode::Dispatch,
        &transport(TransportKind::Timeout)
    ));
    let answer = BaseRegistryClientError::GatewayAnswer { status: 503 };
    assert!(!never_left(Mode::Dispatch, &answer));
}

/// The refusal that this contract gives a path, if the register answered
/// with exactly that. Every other failure keeps its own meaning.
fn mapped(op: &Operation, error: &BaseRegistryClientError) -> Option<Refusal> {
    let SendError::Problem(code) = SendError::from_client(error) else {
        return None;
    };
    Refusal::candidate(code).filter(|refusal| {
        op.outputs
            .get("status")
            .is_some_and(|f| f.accepts(&json!(refusal.status())))
    })
}

type Targets = BTreeMap<String, (String, u64)>;

/// Compare the record as it is now with the revision that this step was decided
/// on. Only a later revision is a change of the record. Anything else does not
/// fit what the register itself said before.
fn check_revision(now: &str, decided: u64) -> Result<()> {
    if now == decided.to_string() {
        return Ok(());
    }
    let later = now
        .parse::<u64>()
        .is_ok_and(|n| n > decided && n <= MAX_REVISION && now == n.to_string());
    Err(if later {
        Error::Conflict
    } else {
        Error::Invalid
    })
}

fn check_supporting(instant: bool, native: Option<&Value>, projected: &Value) -> Result<()> {
    let native = native.ok_or(Error::Invalid)?;
    if instant {
        require(project_instant(native)? == *projected)
    } else {
        require(native == projected)
    }
}

pub(super) struct Command {
    key: BRegIdempotencyKey,
    inputs: Map<String, Value>,
    targets: Targets,
    supporting: BTreeMap<String, Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Preparation {
    scope: ContentDigest,
    // Preserve the canonical byte sequence through JSONB storage.
    command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller: Option<ContentDigest>,
}

impl Target {
    pub(super) fn supporting(&self, source: &Value, identity: &str) -> Result<Value> {
        let row = &source["evidence"];
        require(
            row["historical"] == false
                && row["identity"] == identity
                && row["route"] == self.route.as_str()
                && row["dataset"] == self.dataset.as_str(),
        )?;
        let mut fields = row["selection"]
            .as_object()
            .ok_or(Error::Invalid)?
            .iter()
            .filter(|(_, name)| *name == self.field.as_str());
        let (key, _) = fields.next().ok_or(Error::Invalid)?;
        require(fields.next().is_none())?;
        source["output"].get(key).cloned().ok_or(Error::Invalid)
    }
}

impl Action {
    pub(super) fn check(&self, op: &Operation) -> Result<()> {
        require(
            op.settings.get("action").map(String::as_str) == Some(self.name.as_str())
                && !self.effects.is_empty()
                && op.exclusive_key.is_some(),
        )?;
        let mut inputs = BTreeSet::new();
        for field in self.inputs.values() {
            require(op.inputs.contains_key(field.as_str()) && inputs.insert(field.as_str()))?;
        }
        let mut outputs = BTreeSet::new();
        declare(&mut outputs, &op.outputs, "status", Type::Code)?;
        // This immediate protocol has a commit receipt only. A refusal
        // stops the run and cannot drive a declared business branch, unless
        // the contract maps it and settlement by key proves that nothing was
        // or can be saved.
        require(op.immediate_result_issue().is_none())?;
        let mut targets = BTreeSet::new();
        for effect in self.effects.values() {
            if let Some(api) = &effect.target {
                let target = self.targets.get(api).ok_or(Error::Incompatible)?;
                require(
                    target.record_type == effect.record_type
                        && self.inputs.contains_key(api)
                        && targets.insert(api)
                        && op.inputs[self.inputs[api].as_str()].kind == Type::Reference,
                )?;
            }
            if let Some(name) = &effect.record_id {
                declare(&mut outputs, &op.outputs, name.as_str(), Type::Reference)?;
            }
            if let Some(name) = &effect.revision {
                declare(&mut outputs, &op.outputs, name.as_str(), Type::Integer)?;
            }
        }
        if let Some(approval) = &self.approval {
            approval.check(self, op)?;
            require(
                inputs.insert(approval.receipt.as_str())
                    && inputs.insert(approval.subject.as_str()),
            )?;
        }
        require(
            inputs.len() == op.inputs.len()
                && outputs.len() == op.outputs.len()
                && targets.len() == self.targets.len(),
        )
    }

    pub(super) async fn grant(
        &self,
        host: &Register,
        client: &BaseRegistryClient,
    ) -> Result<BRegActionBinding> {
        let metadata = host.metadata(client, &host.profile).await?;
        let binding = metadata
            .select_action(self.name.as_str(), &host.profile)
            .map_err(crate::no_register_grant)?;
        let d = metadata
            .actions()
            .iter()
            .find(|action| action.identifier() == self.name.as_str())
            .ok_or(Error::Denied)?;
        require(
            binding.mode() == BRegActionMode::Immediate
                && !binding.is_handler()
                && binding.definition_revision() == self.definition_revision.as_str()
                && d.attachments().is_empty()
                && binding.target_conditions_path().is_some() != self.targets.is_empty()
                && binding
                    .required_condition_keys()
                    .iter()
                    .map(String::as_str)
                    .eq(self.targets.keys().map(ExternalId::as_str))
                && d.result_effects().len() == self.effects.len()
                && d.inputs().len()
                    == self.inputs.len()
                        + self.approval.as_ref().map_or(0, |approval| {
                            3 + approval.result_files.len() + approval.context_files.len()
                        }),
        )?;
        if let Some(approval) = &self.approval {
            for api in approval.result_files.iter().chain(&approval.context_files) {
                require(d.inputs().iter().any(|f| {
                    f.api_name() == api.as_str() && f.required() && f.schema()["type"] == "string"
                }))?;
            }
        }
        for (api, name) in &self.inputs {
            let input = d
                .inputs()
                .iter()
                .find(|v| v.api_name() == api.as_str())
                .ok_or(Error::Incompatible)?;
            let field = &host.export.inputs[name.as_str()];
            require(
                read::schema_matches(field, input.schema())
                    && (!input.required() || !field.optional),
            )?;
        }
        for (api, target) in &self.targets {
            require(binding.reference_inputs().iter().any(|r| {
                r.api_name() == api.as_str()
                    && r.target_record_type() == target.record_type.as_str()
            }))?;
        }
        let mut targets = json!({});
        for (name, effect) in &self.effects {
            let item = d
                .result_effects()
                .iter()
                .find(|e| e.effect_identifier() == name.as_str())
                .ok_or(Error::Incompatible)?;
            require(item.record_type_identifier() == effect.record_type.as_str())?;
            if let Some(target) = &effect.target {
                require(*item.operation() == BRegOperationKind::Patch)?;
                targets[name.as_str()] = json!(target);
            } else {
                require(*item.operation() == BRegOperationKind::Create)?;
            }
        }
        let approval = self
            .approval
            .as_ref()
            .map(|approval| approval.descriptor(host.group.as_ref()))
            .transpose()?;
        let description = metadata
            .action_metadata()
            .and_then(Value::as_array)
            .and_then(|actions| actions.iter().find(|v| v["id"] == self.name.as_str()))
            .ok_or(Error::Incompatible)?;
        require(
            description["immediateBinding"]
                == json!({
                    "version":1,"receiptLookup":true,"targets":targets,"approvalDigest":approval
                }),
        )?;
        Ok(binding)
    }

    pub(super) async fn check_readers(&self, host: &Register) -> Result<BTreeSet<&str>> {
        let mut instants = BTreeSet::new();
        for (api, target) in &self.targets {
            let reader = host.readers.get(api.as_str()).ok_or(Error::Denied)?;
            let metadata = host.metadata(&reader.client, &reader.profile).await?;
            let grant = read::permitted_fields(
                &metadata,
                &reader.profile,
                target.route.as_str(),
                target.dataset.as_str(),
                target.record_type.as_str(),
                false,
                &BTreeSet::from([target.field.as_str()]),
            )?;
            let field = grant
                .fields()
                .iter()
                .find(|f| f.api_name() == target.field.as_str())
                .ok_or(Error::Denied)?;
            // Only a typed date-time was normalized by the original read.
            if read::schema_matches(
                &Field {
                    kind: Type::Instant,
                    ..Field::default()
                },
                field.schema(),
            ) {
                instants.insert(api.as_str());
            }
        }
        Ok(instants)
    }

    pub(super) fn command(&self, host: &Register, request: &Invocation) -> Result<Command> {
        let values = host.values(request)?;
        let mut inputs = Map::new();
        for (api, key) in &self.inputs {
            if let Some(value) = values.get(key.as_str()) {
                inputs.insert(api.to_string(), value.clone());
            }
        }
        let mut targets = Targets::new();
        let mut supporting = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (api, target) in &self.targets {
            let name = self.inputs[api].as_str();
            let proof = host.proofs.get(name).ok_or(Error::Invalid)?;
            let source = proof.selected(&request.protected)?;
            let record = &source["evidence"];
            let id = values[name].as_str().ok_or(Error::Invalid)?;
            check_id(id)?;
            let revision = record["revision"]
                .as_u64()
                .filter(|n| (1..MAX_REVISION).contains(n))
                .ok_or(Error::Invalid)?;
            require(
                source["output"][&proof.field] == id
                    && record["recordId"] == id
                    && record["recordType"] == target.record_type.as_str()
                    && record["source"] == host.config.source.as_str()
                    && seen.insert((&target.record_type, id)),
            )?;
            supporting.insert(api.to_string(), target.supporting(source, &proof.field)?);
            targets.insert(api.to_string(), (id.to_owned(), revision));
        }
        if let Some(approval) = &self.approval {
            approval.attach(host, request, &mut inputs)?;
        }
        let key = BRegIdempotencyKey::parse(&request.operation_key)
            .map_err(|registry_breg_client::BRegIdempotencyKeyError| Error::Invalid)?;
        Ok(Command {
            inputs,
            key,
            targets,
            supporting,
        })
    }

    async fn conditions(
        &self,
        host: &Register,
        client: &BaseRegistryClient,
        action: &BRegActionBinding,
        command: &Command,
    ) -> Result<BRegActionInvocationRequest> {
        let mut conditions = None;
        if !self.targets.is_empty() {
            let refs = command
                .targets
                .iter()
                .map(|(key, (id, _))| (key.clone(), json!(id)))
                .collect();
            let request = BRegActionTargetConditionsRequest::new(action, refs)
                .map_err(crate::invalid_action)?;
            conditions = Some(
                client
                    .action_target_conditions(action, &request)
                    .await
                    .map_err(breg_error)?
                    .value,
            );
            // After obtaining opaque conditions, verify each original, monotonic
            // revision. The register would refuse an action that was decided on an
            // earlier one. Movement thereafter is guarded atomically by the owner.
            let instants = self.check_readers(host).await?;
            for (api, target) in &self.targets {
                let reader = host.readers.get(api.as_str()).ok_or(Error::Denied)?;
                let (id, revision) = &command.targets[api.as_str()];
                let options = read::options(&reader.profile, [target.field.as_str()])?;
                let row = reader
                    .client
                    .get_record(target.route.as_str(), id, &options)
                    .await
                    .map_err(breg_error)?
                    .value;
                require(
                    row.meta.registry_id == host.config.source.as_str()
                        && row.meta.dataset_id == target.dataset.as_str()
                        && row.meta.record_type_id == target.record_type.as_str()
                        && row.data.record_id == *id
                        && row.data.domain_data.len() == 1,
                )?;
                check_revision(&row.data.revision_id, *revision)?;
                check_supporting(
                    instants.contains(api.as_str()),
                    row.data.domain_data.get(target.field.as_str()),
                    &command.supporting[api.as_str()],
                )?;
            }
        }
        BRegActionInvocationRequest::new(action, command.inputs.clone(), conditions.as_ref())
            .map_err(crate::invalid_action)
    }

    fn scope(
        &self,
        host: &Register,
        request: &Invocation,
        command: &Command,
        prepared: &str,
    ) -> Result<ContentDigest> {
        digest(&json!({
            "run":request.run,"step":request.step,"process":host.process,"operation":request.operation,
            "key":request.operation_key,"destination":request.destination,"audience":request.audience,
            "role":request.service_role,"binding":request.binding_revision,
            "registry":host.config.registry_revision,"definition":self.definition_revision,"profile":host.profile,
            "call":request.call,"targets":command.targets,"supporting":command.supporting,"inputs":command.inputs,"prepared":prepared
        }))
    }

    pub(super) async fn prepare(&self, host: &Register, request: &Invocation) -> Result<Value> {
        require(request.protected.get("prepared").is_none())?;
        let command = self.command(host, request)?;
        let caller = Caller::current(&host.token).await?;
        // The register signs in only accounts that it can name.
        let id = caller.id().cloned().ok_or(Error::Denied)?;
        let client = host.client.with_bearer_token(caller.token);
        let action = self.grant(host, &client).await?;
        BRegActionInvocationRequest::validate_inputs(&action, &command.inputs)
            .map_err(crate::invalid_action)?;
        let invocation = self.conditions(host, &client, &action, &command).await?;
        let frozen = client
            .prepare_action(&action, &invocation, &command.key)
            .map_err(breg_error)?;
        let bytes =
            std::str::from_utf8(frozen.as_bytes()).map_err(|_non_utf8_action| Error::Invalid)?;
        Ok(serde_json::to_value(Preparation {
            scope: self.scope(host, request, &command, bytes)?,
            command: bytes.to_owned(),
            caller: Some(id),
        })?)
    }

    pub(super) fn project_effects(&self, expected: &Targets, results: &Value) -> Result<Value> {
        require(
            results
                .as_object()
                .is_some_and(|r| r.len() == self.effects.len()),
        )?;
        let mut output = json!({"status":"committed"});
        let mut identities = BTreeSet::new();
        for (name, effect) in &self.effects {
            let row = &results[name.as_str()];
            let id = row["recordId"].as_str().ok_or(Error::Invalid)?;
            check_id(id)?;
            require(
                row["recordType"] == effect.record_type.as_str()
                    && identities.insert((&effect.record_type, id)),
            )?;
            if let Some(key) = &effect.target {
                let (record, revision) = expected.get(key.as_str()).ok_or(Error::Invalid)?;
                require(
                    record == id
                        && row["revision"] == revision.checked_add(1).ok_or(Error::Invalid)?,
                )?;
            } else {
                require(row["revision"] == 1)?;
            }
            if let Some(key) = &effect.record_id {
                output[key.as_str()] = json!(id);
            }
            if let Some(key) = &effect.revision {
                output[key.as_str()] = row["revision"].clone();
            }
        }
        Ok(output)
    }

    pub(super) async fn observe(
        &self,
        host: &Register,
        request: &Invocation,
        mode: Mode,
    ) -> Result<Observation> {
        let command = self.command(host, request)?;
        let prepared: Preparation = serde_json::from_value(request.protected["prepared"].clone())?;
        require(prepared.scope == self.scope(host, request, &command, &prepared.command)?)?;
        let caller = match Caller::current(&host.token).await {
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            caller => caller?,
        };
        if caller.changed(request) {
            return Ok(Observation::OtherAccount);
        }
        let client = host.client.with_bearer_token(caller.token);
        let frozen = BRegPreparedAction::from_slice(prepared.command.as_bytes())
            .map_err(|_invalid_prepared_action| Error::Invalid)?;
        let binding = match self.grant(host, &client).await {
            // The contract could not be read, so the action was never invoked.
            // What follows the invocation proves nothing of the kind.
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            Err(Error::Unauthenticated) if mode == Mode::Dispatch => {
                return Ok(crate::sign_in_refused(Observation::Refused))
            }
            binding => binding?,
        };
        let response = match mode {
            Mode::Dispatch => {
                let invocation = client
                    .recover_action(&binding, &frozen, &command.inputs, &command.key)
                    .map_err(|_unverified_action_replay| Error::Invalid)?;
                let sent = client
                    .invoke_action(&binding, &invocation, &command.key)
                    .await;
                match sent.as_ref().err().and_then(|e| mapped(&host.export, e)) {
                    None => sent,
                    // The refusal alone is insufficient. An earlier send may
                    // have committed and a late one still could. Prevent any
                    // commit on this key, or surface the commit, or hold.
                    Some(refusal) => match client
                        .settle_action_receipt(&binding, &frozen, &command.inputs, &command.key)
                        .await
                    {
                        Ok(response) => match response.value {
                            BRegActionSettlement::Prevented => {
                                return Ok(Observation::Confirmed {
                                    output: json!({"status":refusal.status()}),
                                    evidence: json!({"prevented":true,"key":request.operation_key}),
                                    completed_at: None,
                                })
                            }
                            BRegActionSettlement::Committed(receipt) => {
                                Ok(registry_breg_client::BRegComplete {
                                    value: receipt,
                                    metadata: response.metadata,
                                })
                            }
                        },
                        // Never report this as an attempt that sent nothing.
                        Err(error) => {
                            return Ok(match error.status() {
                                Some(401 | 403) => crate::failed_attempt(breg_error(error)),
                                _ => Observation::Unknown,
                            })
                        }
                    },
                }
            }
            Mode::Lookup => {
                client
                    .observe_action_receipt(&binding, &frozen, &command.inputs, &command.key)
                    .await
            }
            Mode::Close => match client
                .settle_action_receipt(&binding, &frozen, &command.inputs, &command.key)
                .await
            {
                Ok(response) => match response.value {
                    BRegActionSettlement::Prevented => {
                        return Ok(Observation::Closed {
                            evidence: json!({"prevented":true,"key":request.operation_key}),
                        })
                    }
                    BRegActionSettlement::Committed(receipt) => {
                        Ok(registry_breg_client::BRegComplete {
                            value: receipt,
                            metadata: response.metadata,
                        })
                    }
                },
                Err(e) => Err(e),
            },
            Mode::ResumeUpload => return Err(Error::Invalid),
        };
        match response {
            Ok(response) => {
                let receipt = response.value;
                require(
                    receipt.action_identifier() == self.name.as_str()
                        && receipt.acting_for().is_none()
                        && !receipt.application_identifier().is_nil(),
                )?;
                let evidence = serde_json::to_value(receipt)?;
                let output = self.project_effects(&command.targets, &evidence["results"])?;
                Ok(Observation::Confirmed {
                    output,
                    evidence,
                    completed_at: None,
                })
            }
            Err(error) if refused(mode, error.status(), error.problem_code()) => {
                Ok(Observation::ConditionRefused)
            }
            Err(error)
                if mode == Mode::Lookup
                    && error.problem_code() == Some(BRegProblemCode::ActionReceiptAbsent) =>
            {
                Ok(Observation::NoReceipt)
            }
            Err(error) if never_left(mode, &error) => Ok(Observation::NotDispatched),
            Err(error) => {
                let (status, code) = (error.status(), error.problem_code());
                Ok(
                    match (
                        denied_write(mode, status, code),
                        declined(mode, status, code),
                    ) {
                        (Some(denied), _) => denied,
                        (None, Some(code)) => Observation::Rejected {
                            code: Some(code.into()),
                        },
                        (None, None) => crate::failed_attempt(breg_error(error)),
                    },
                )
            }
        }
    }
}

#[test]
fn supporting_instant_rechecks_the_projected_value_without_coercing_text() {
    let fields: Fields = serde_json::from_value(json!({"when":{"type":"instant"}})).unwrap();
    let native = json!("2030-01-05T00:01:02.012345+01:30");
    let mut projection = json!({"when":native});
    validate_projection(&fields, &mut projection).unwrap();
    let projected = &projection["when"];
    check_supporting(true, Some(&native), projected).unwrap();
    check_supporting(false, Some(&native), &native).unwrap();
    assert!(check_supporting(false, Some(&native), projected).is_err());
    assert!(check_supporting(true, None, projected).is_err());
    for invalid in [
        json!("2030-01-05T00:01:02.012346+01:30"),
        json!("2030-01-05T00:01:02.0123450001+01:30"),
        json!("2030-01-05T00:01:02"),
        Value::Null,
    ] {
        assert!(check_supporting(true, Some(&invalid), projected).is_err());
    }
}

#[test]
fn refusal_needs_an_exact_owner_precondition_on_dispatch() {
    let code = Some(BRegProblemCode::PreconditionFailed);
    assert!(refused(Mode::Dispatch, Some(412), code));
    for mode in [Mode::Close, Mode::Lookup] {
        assert!(!refused(mode, Some(412), code));
    }
    assert!(!refused(Mode::Dispatch, Some(412), None));
    assert!(!refused(Mode::Dispatch, Some(409), code));
    assert!(!refused(
        Mode::Dispatch,
        Some(412),
        Some(BRegProblemCode::MutationConflict)
    ));
}
