// SPDX-License-Identifier: Apache-2.0
//! Authored Proposal journeys exercise only the ordinary authenticated source API.
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{timeout, Instant};

use super::*;
use crate::contract::ProposalOperation;
use crate::model::{CompiledActionExecution, CompiledProposalPermission};
use crate::startup::{BackgroundTask, OperationalEvent, SupervisedTask};

struct ApplicationAttempt {
    step_deadline: Instant,
    result: oneshot::Sender<bool>,
}

/// The schema test owns this worker until cleanup. Each waiting step can ask
/// for one production application attempt at a time.
pub(super) struct ApplicationWorker {
    attempts: mpsc::Sender<ApplicationAttempt>,
    shutdown: watch::Sender<bool>,
    task: SupervisedTask,
}

impl ApplicationWorker {
    pub(super) fn spawn(mutations: Arc<PostgresRecordMutationService>) -> Self {
        let (attempts, mut requested) = mpsc::channel::<ApplicationAttempt>(1);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = SupervisedTask::spawn(
            BackgroundTask::ReviewWorker,
            async move {
                while let Some(attempt) = requested.recv().await {
                    let worked =
                        if attempt.result.is_closed() || Instant::now() >= attempt.step_deadline {
                            false
                        } else {
                            match mutations.run_automatic_proposal_once().await {
                                Ok(worked) => worked,
                                Err(_) => {
                                    OperationalEvent::ReviewWorkerIterationFailed.emit();
                                    false
                                }
                            }
                        };
                    // The step may have timed out. The worker's transaction
                    // and lease govern the attempt even without a waiter.
                    let _ = attempt.result.send(worked);
                }
            },
            shutdown_rx,
            None,
        );
        Self {
            attempts,
            shutdown,
            task,
        }
    }

    pub(super) async fn run_once(&self, step_deadline: Instant) -> Result<bool, FixtureError> {
        let (result, completed) = oneshot::channel();
        self.attempts
            .send(ApplicationAttempt {
                step_deadline,
                result,
            })
            .await
            .map_err(|_| FixtureError::ExecutionRefused)?;
        completed.await.map_err(|_| FixtureError::ExecutionRefused)
    }

    pub(super) async fn shutdown(self, grace: Duration) {
        let Self {
            attempts,
            shutdown,
            mut task,
        } = self;
        shutdown.send_replace(true);
        drop(attempts);
        if timeout(grace, task.join()).await.is_err() {
            // Cancel and join like serve. An unfinished committed claim
            // retains its token, attempt count and expiry for lease recovery.
            task.abort_and_join().await;
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub(super) enum ProposalJourneyOperation {
    Start,
    Get,
    Edit,
    Submit,
    Revise,
    Rebase,
    Retry,
    Cancel,
    Apply,
    GetReviewContext,
    GetReviewStatus,
    /// Write `text` to the Proposal's message thread.
    Message,
    /// Mark the thread read through the newest message the capture shows.
    ReadMessages,
}

impl ProposalJourneyOperation {
    fn grant(self) -> Option<ProposalOperation> {
        Some(match self {
            Self::Start => return None,
            Self::Get => ProposalOperation::Get,
            Self::Edit => ProposalOperation::Edit,
            Self::Submit => ProposalOperation::Submit,
            Self::Revise => ProposalOperation::Revise,
            Self::Rebase => ProposalOperation::Rebase,
            Self::Retry => ProposalOperation::Retry,
            Self::Cancel => ProposalOperation::Cancel,
            Self::Apply => ProposalOperation::Apply,
            Self::GetReviewContext => ProposalOperation::GetReviewContext,
            Self::GetReviewStatus => ProposalOperation::GetReviewStatus,
            Self::Message | Self::ReadMessages => ProposalOperation::Message,
        })
    }
    /// The value of `request.transition`, as the author writes it.
    fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Get => "get",
            Self::Edit => "edit",
            Self::Submit => "submit",
            Self::Revise => "revise",
            Self::Rebase => "rebase",
            Self::Retry => "retry",
            Self::Cancel => "cancel",
            Self::Apply => "apply",
            Self::GetReviewContext => "get-review-context",
            Self::GetReviewStatus => "get-review-status",
            Self::Message => "message",
            Self::ReadMessages => "read-messages",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Get => "",
            Self::Edit => "edit",
            Self::Submit => "submit",
            Self::Revise => "revise",
            Self::Rebase => "rebase",
            Self::Retry => "retry",
            Self::Cancel => "cancel",
            Self::Apply => "apply",
            Self::GetReviewContext => "review-context",
            Self::GetReviewStatus => "review-status",
            Self::Message => "messages",
            Self::ReadMessages => "messages/read",
        }
    }
    fn reads(self) -> bool {
        matches!(
            self,
            Self::Get | Self::GetReviewContext | Self::GetReviewStatus
        )
    }
}

fn profile(grant: &CompiledProposalPermission) -> Result<AccessProfileSource, FixtureError> {
    // Reuse the same claim and target-boundary projection as Action journeys.
    action_profile_from_grant(&CompiledActionPermission {
        profile_id: grant.profile_id.clone(),
        acting_for: grant.acting_for.clone(),
        require_access_reason: grant.require_access_reason,
        default: grant.default,
        actor_kind: grant.actor_kind,
        task_grant: grant.task_grant.clone(),
        requester_clients: grant.requester_clients.clone(),
        principal_claim: grant.principal_claim.clone(),
        required_scopes: grant.required_scopes.clone(),
        required_purposes: grant.required_purposes.clone(),
        operations: BTreeSet::new(),
        results: BTreeSet::new(),
        targets: grant
            .targets
            .iter()
            .map(|target| crate::model::CompiledActionTargetPermission {
                entity_id: target.entity_id.clone(),
                operation: Operation::Get,
                source: crate::model::CompiledActionTargetUseSource::Input {
                    input: "target".to_owned(),
                },
                row_boundaries: target.row_boundaries.clone(),
                membership_boundaries: target.membership_boundaries.clone(),
            })
            .collect(),
    })
}

pub(super) fn validate_step(
    step: StepSource,
    registry: &CompiledRegistry,
    captures: &mut BTreeMap<String, CaptureSource>,
    ids: &mut BTreeSet<String>,
) -> Result<ValidatedStep, FixtureError> {
    let ActionSource::Proposal {
        operation,
        proposal_capture,
        etag_capture,
        submission_capture,
        input,
        idempotency_key,
        wait_seconds,
        ..
    } = &step.request
    else {
        return Err(FixtureError::JourneyShapeRefused);
    };
    let transition = operation.name();
    if !step.entity.is_empty() {
        return Err(refuse(
            "breg.journeys.request-target",
            "/recordType",
            "a `proposal` request runs an Action, and the step names a Record type",
            "Remove `recordType`, and name the Action in `action`.",
        ));
    }
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| Some(&action.id) == step.action.as_ref())
        .ok_or_else(|| unknown_action(registry))?;
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(refuse(
            "breg.journeys.action-execution",
            "/request/type",
            format!(
                "Action `{}` runs immediately, so it takes no Proposal",
                action.id
            ),
            "Use request type `invoke`, without `transition`.",
        ));
    };
    let is_start = *operation == ProposalJourneyOperation::Start;
    let profile = if is_start {
        let granted = || {
            action
                .permissions
                .iter()
                .filter(|grant| grant.operations.contains(&Operation::Start))
        };
        let grant = granted()
            .find(|grant| grant.profile_id == step.access_profile)
            .ok_or_else(|| {
                refused_transition(
                    registry,
                    action,
                    proposal,
                    &step.access_profile,
                    transition,
                    granted().map(|grant| &grant.profile_id),
                )
            })?;
        action_profile_from_grant(grant)?
    } else {
        let granted = || {
            proposal.permissions.iter().filter(|grant| {
                operation
                    .grant()
                    .is_some_and(|operation| grant.operations.contains(&operation))
            })
        };
        let grant = granted()
            .find(|grant| grant.profile_id == step.access_profile)
            .ok_or_else(|| {
                refused_transition(
                    registry,
                    action,
                    proposal,
                    &step.access_profile,
                    transition,
                    granted().map(|grant| &grant.profile_id),
                )
            })?;
        profile(grant)?
    };
    validate_claims(&step.claims, &profile, step.expect.outcome)?;
    if let Some(key) = idempotency_key.as_deref() {
        validate_idempotency_key_source(key)?;
    }
    validate_request_members(&step.request)?;
    for (pointer, reference) in [
        ("/request/proposalCapture", proposal_capture),
        ("/request/etagCapture", etag_capture),
        ("/request/submissionCapture", submission_capture),
    ] {
        let Some(reference) = reference else {
            continue;
        };
        if captures
            .get(reference)
            .and_then(|source| source.proposal_action.as_deref())
            != Some(action.id.as_str())
        {
            return Err(refuse(
                "breg.journeys.capture-proposal",
                pointer,
                format!(
                    "this is not an earlier capture of a Proposal of Action `{}`; those captures are: {}",
                    action.id,
                    names(
                        captures
                            .iter()
                            .filter(|(_, source)| {
                                source.proposal_action.as_deref() == Some(action.id.as_str())
                            })
                            .map(|(capture, _)| capture)
                    )
                ),
                "Add `capture` to the step that starts or reads the Proposal, and name that capture here.",
            ));
        }
    }
    if matches!(
        *operation,
        ProposalJourneyOperation::Start
            | ProposalJourneyOperation::Edit
            | ProposalJourneyOperation::Rebase
    ) || *operation == ProposalJourneyOperation::Revise && !input.is_empty()
    {
        validate_action_input_map(input, action, captures, None, false)?;
    } else if !input.is_empty() {
        return Err(unused_member("input", transition));
    }
    // A wait repeats only a read, until fields of a success match.
    if wait_seconds.is_some_and(|seconds| {
        *operation != ProposalJourneyOperation::Get
            || !(1..=MAXIMUM_WAIT_SECONDS).contains(&seconds)
            || step.expect.outcome != ExpectedOutcome::Success
            || step.expect.fields.is_empty()
    }) {
        return Err(refuse(
            "breg.journeys.wait-seconds",
            "/request/waitSeconds",
            format!("only a `get` transition that expects success and states `expect.fields` waits, from 1 to {MAXIMUM_WAIT_SECONDS} seconds"),
            "Move `waitSeconds` to such a step, or remove it.",
        ));
    }
    let result_captures = validate_result_captures(&step, *operation, action, captures, ids)?;
    let mut expect = step.expect.clone();
    if let Some(name) = expect
        .fields
        .keys()
        .find(|name| !EXPECTED_FIELDS.contains(&name.as_str()))
    {
        return Err(refuse_key(
            "breg.journeys.proposal-field",
            member("/expect/fields", name),
            format!(
                "a `proposal` step compares members of the Proposal, not fields of a Record; the members are: {}",
                names(EXPECTED_FIELDS)
            ),
            "Expect one of these members. To compare a Record the Proposal wrote, capture it with `captureResults` on a `get` or `apply` transition and read it in a later `get` step.",
        ));
    }
    expect.fields.clear();
    // Start returns 201; other Proposal representations return 200.
    if is_start && expect.outcome == ExpectedOutcome::Success {
        if expect.status != 201 {
            return Err(FixtureError::JourneyShapeRefused);
        }
        expect.status = 200;
    }
    validate_expectation(&expect, Operation::Invoke, step.capture.is_some(), false)?;
    if step.capture.is_some()
        && matches!(
            *operation,
            ProposalJourneyOperation::GetReviewContext | ProposalJourneyOperation::GetReviewStatus
        )
    {
        return Err(refuse(
            "breg.journeys.capture-unavailable",
            "/capture",
            format!("transition `{transition}` answers no Proposal to capture"),
            "Remove `capture`, and capture the Proposal in a step that starts, changes or reads it.",
        ));
    }
    if let Some(alias) = &step.capture {
        declare_capture(alias, "/capture".to_owned(), ids)?;
        captures.insert(
            alias.clone(),
            CaptureSource {
                entity: None,
                has_etag: true,
                condition_map: false,
                proposal_action: Some(action.id.clone()),
            },
        );
    }
    let path = if is_start {
        action.route.clone()
    } else {
        format!(
            "/v1/proposals/{{proposal_id}}{}{}",
            if operation.path().is_empty() { "" } else { "/" },
            operation.path()
        )
    };
    let problem_bindings = compile_problem_bindings(
        &step.expect,
        &step.request,
        None,
        Some(&action.id),
        &profile.readable_fields,
        &step.access_profile,
        registry,
    )?;
    Ok(ValidatedStep {
        id: step.id,
        actor: step.actor,
        entity: None,
        action_id: Some(action.id.clone()),
        access_profile: step.access_profile,
        claims: step.claims,
        route: FixtureRoute::Proposal(path),
        profile,
        response_readable_fields: BTreeSet::new(),
        action: step.request,
        expect: step.expect,
        problem_bindings,
        capture: step.capture,
        capture_results: result_captures,
        // A Proposal answer is matched on its own members alone.
        hierarchy_move: None,
    })
}

/// The members of a Proposal a step may compare.
const EXPECTED_FIELDS: [&str; 6] = [
    "state",
    "submissionVersion",
    "effectDigest",
    "applicationStatus",
    "status",
    "turn",
];

/// Refuse a transition the step's access profile does not grant, and name
/// what the profile grants on the Action, or the profiles that grant it.
fn refused_transition<'a>(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    proposal: &crate::model::CompiledProposalPolicy,
    access_profile: &str,
    transition: &str,
    granted: impl Iterator<Item = &'a String>,
) -> FixtureError {
    let mut held = BTreeSet::new();
    if action.permissions.iter().any(|grant| {
        grant.profile_id == access_profile && grant.operations.contains(&Operation::Start)
    }) {
        held.insert("start");
    }
    for grant in &proposal.permissions {
        if grant.profile_id == access_profile {
            held.extend(grant.operations.iter().map(|operation| operation.as_str()));
        }
    }
    if held.is_empty() {
        return refused_access_profile(
            registry,
            access_profile,
            &format!("Action `{}`", action.id),
            granted,
        );
    }
    refuse(
        "breg.journeys.transition-not-granted",
        "/request/transition",
        format!(
            "access profile `{access_profile}` does not grant `{transition}` on Action `{}`; it grants: {}. These access profiles grant `{transition}`: {}",
            action.id,
            names(held),
            names(granted)
        ),
        "Use an access profile that grants the transition, or add the operation to this profile's permission on the Action.",
    )
}

/// Hold a `proposal` request to the members its transition takes.
fn validate_request_members(request: &ActionSource) -> Result<(), FixtureError> {
    let ActionSource::Proposal {
        operation,
        proposal_capture,
        etag_capture,
        submission_capture,
        idempotency_key,
        text,
        ..
    } = request
    else {
        return Err(FixtureError::JourneyShapeRefused);
    };
    let operation = *operation;
    let is_start = operation == ProposalJourneyOperation::Start;
    // Mark-read takes neither a condition nor a key, as a read does.
    let unconditional = operation.reads() || operation == ProposalJourneyOperation::ReadMessages;
    for (name, written, taken) in [
        ("proposalCapture", proposal_capture.is_some(), !is_start),
        (
            "etagCapture",
            etag_capture.is_some(),
            !is_start && !unconditional,
        ),
        (
            "submissionCapture",
            submission_capture.is_some(),
            operation == ProposalJourneyOperation::Apply,
        ),
        ("idempotencyKey", idempotency_key.is_some(), !unconditional),
        (
            "text",
            text.is_some(),
            operation == ProposalJourneyOperation::Message,
        ),
    ] {
        if written && !taken {
            return Err(unused_member(name, operation.name()));
        }
    }
    if !is_start && proposal_capture.is_none() {
        return Err(refuse(
            "breg.journeys.request-member-missing",
            "/request/proposalCapture",
            format!(
                "transition `{}` works on a Proposal an earlier step captured, and the request names none",
                operation.name()
            ),
            "Add `capture` to the step that starts or reads the Proposal, and name that capture in `proposalCapture`.",
        ));
    }
    if operation == ProposalJourneyOperation::Message && text.is_none() {
        return Err(refuse(
            "breg.journeys.request-member-missing",
            "/request/text",
            "transition `message` writes text to the Proposal's thread, and the request holds none",
            "Add `text` with the message to write.",
        ));
    }
    Ok(())
}

fn unused_member(name: &str, transition: &str) -> FixtureError {
    refuse_key(
        "breg.journeys.request-member-unused",
        format!("/request/{name}"),
        format!("transition `{transition}` takes no `{name}`"),
        format!("Remove `{name}` from the request."),
    )
}

/// The longest a Proposal Get step may wait.
const MAXIMUM_WAIT_SECONDS: u8 = 60;

/// How long a Proposal step waits, when it is a waiting Get.
pub(super) fn wait_seconds(step: &ValidatedStep) -> Option<u8> {
    match &step.action {
        ActionSource::Proposal { wait_seconds, .. } => *wait_seconds,
        _ => None,
    }
}

/// Validate `captureResults` on a Proposal step and register each alias as a
/// record capture. An application's result links name a Record type and a
/// record, not an effect, so an effect is captured only when it is the
/// Action's one effect on its Record type; the returned map is keyed by that
/// Record type.
fn validate_result_captures(
    step: &StepSource,
    operation: ProposalJourneyOperation,
    action: &CompiledAction,
    captures: &mut BTreeMap<String, CaptureSource>,
    ids: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, String>, FixtureError> {
    let mut by_record_type = BTreeMap::new();
    if step.capture_results.is_empty() {
        return Ok(by_record_type);
    }
    if !matches!(
        operation,
        ProposalJourneyOperation::Get | ProposalJourneyOperation::Apply
    ) || step.expect.outcome != ExpectedOutcome::Success
    {
        return Err(refused_capture_results());
    }
    for (effect, alias) in &step.capture_results {
        let pointer = member("/captureResults", effect);
        let record_type = &action
            .effects
            .iter()
            .find(|compiled| compiled.id == *effect)
            .ok_or_else(|| {
                refuse_key(
                    "breg.journeys.result-unknown",
                    pointer.as_str(),
                    format!(
                        "Action `{}` declares no effect with this id; its effects are: {}",
                        action.id,
                        names(action.effects.iter().map(|effect| &effect.id))
                    ),
                    "Name one of these effects in `captureResults`.",
                )
            })?
            .target
            .entity_id;
        if action
            .effects
            .iter()
            .filter(|compiled| compiled.target.entity_id == *record_type)
            .count()
            != 1
        {
            return Err(refuse_key(
                "breg.journeys.result-ambiguous",
                pointer,
                format!(
                    "Action `{}` has several effects on Record type `{record_type}`, and the Proposal's result links cannot tell them apart",
                    action.id
                ),
                "Remove this capture, and check the Records with a `list` step.",
            ));
        }
        declare_capture(alias, pointer, ids)?;
        captures.insert(
            alias.clone(),
            CaptureSource {
                entity: Some(record_type.clone()),
                has_etag: false,
                condition_map: false,
                proposal_action: None,
            },
        );
        by_record_type.insert(record_type.clone(), alias.clone());
    }
    Ok(by_record_type)
}

/// Capture each record the step names from the application's result links.
pub(super) fn capture_results(
    step: &ValidatedStep,
    document: &Value,
    observations: &mut BTreeMap<String, Observation>,
) -> Result<(), FixtureError> {
    let links = document
        .pointer("/application/resultLinks")
        .and_then(Value::as_array)
        .ok_or(FixtureError::ResponseShapeRefused)?;
    for (record_type, alias) in &step.capture_results {
        let mut matching = links
            .iter()
            .filter(|link| link["recordType"].as_str() == Some(record_type));
        let (Some(link), None) = (matching.next(), matching.next()) else {
            return Err(FixtureError::ResponseShapeRefused);
        };
        let record_id = link["recordId"]
            .as_str()
            .filter(|value| uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == *value))
            .ok_or(FixtureError::ResponseShapeRefused)?;
        let revision = link["revision"]
            .as_u64()
            .ok_or(FixtureError::ResponseShapeRefused)?;
        observations.insert(
            alias.clone(),
            Observation {
                kind: ObservationKind::Record {
                    record_id: record_id.to_owned(),
                    etag: format!("\"breg-action-result-{revision}\""),
                },
            },
        );
    }
    Ok(())
}

fn observed<'a>(
    observations: &'a BTreeMap<String, Observation>,
    reference: &str,
) -> Result<(&'a Value, &'a str), FixtureError> {
    match &observations
        .get(reference)
        .ok_or(FixtureError::RequestConstructionRefused)?
        .kind
    {
        ObservationKind::Proposal { document, etag } => Ok((document, etag)),
        _ => Err(FixtureError::RequestConstructionRefused),
    }
}

pub(super) fn request(
    journey: &str,
    step: &ValidatedStep,
    observations: &BTreeMap<String, Observation>,
    token: &str,
) -> Result<Request<Body>, FixtureError> {
    let ActionSource::Proposal {
        operation,
        proposal_capture,
        etag_capture,
        submission_capture,
        input,
        idempotency_key,
        text,
        ..
    } = &step.action
    else {
        return Err(FixtureError::RequestConstructionRefused);
    };
    let mut path = step.route.path().to_owned();
    let mut if_match = None;
    if let Some(reference) = proposal_capture {
        let (document, etag) = observed(observations, reference)?;
        let id = document["id"]
            .as_str()
            .ok_or(FixtureError::RequestConstructionRefused)?;
        path = path.replace("{proposal_id}", id);
        if !operation.reads() && *operation != ProposalJourneyOperation::ReadMessages {
            if_match = Some(
                etag_capture
                    .as_deref()
                    .map(|reference| observed(observations, reference).map(|(_, etag)| etag))
                    .transpose()?
                    .unwrap_or(etag),
            );
        }
    }
    path.push_str("?accessProfile=");
    percent_encode_query_value(&step.access_profile, &mut path);
    let body = match *operation {
        ProposalJourneyOperation::Start
        | ProposalJourneyOperation::Edit
        | ProposalJourneyOperation::Rebase => {
            json!({"input":resolve_fixture_value_refs(&Value::Object(input.clone()), observations)?})
        }
        ProposalJourneyOperation::Revise if !input.is_empty() => {
            json!({"input":resolve_fixture_value_refs(&Value::Object(input.clone()), observations)?})
        }
        ProposalJourneyOperation::Apply => {
            let reference = submission_capture
                .as_ref()
                .or(proposal_capture.as_ref())
                .ok_or(FixtureError::RequestConstructionRefused)?;
            let (document, _) = observed(observations, reference)?;
            json!({"submissionVersion":document["submissionVersion"],"effectDigest":document["effectDigest"]})
        }
        ProposalJourneyOperation::Message => {
            json!({"text":text.as_deref().ok_or(FixtureError::RequestConstructionRefused)?})
        }
        // Read through the newest message the captured document shows.
        ProposalJourneyOperation::ReadMessages => {
            let reference = proposal_capture
                .as_ref()
                .ok_or(FixtureError::RequestConstructionRefused)?;
            let (document, _) = observed(observations, reference)?;
            let through = document["messages"]["items"][0]["id"]
                .as_str()
                .ok_or(FixtureError::RequestConstructionRefused)?;
            json!({ "through": through })
        }
        _ => json!({}),
    };
    let mut request = authenticated_json_request(
        if operation.reads() {
            Method::GET
        } else {
            Method::POST
        },
        &path,
        token,
        &body,
    )?;
    if operation.reads() {
        *request.body_mut() = Body::empty();
        request.headers_mut().remove(CONTENT_TYPE);
    } else if *operation != ProposalJourneyOperation::ReadMessages {
        let key = format!(
            "fixture-{journey}-{}-{}",
            step.action_id
                .as_deref()
                .ok_or(FixtureError::RequestConstructionRefused)?,
            idempotency_key.as_deref().unwrap_or(&step.id)
        );
        request.headers_mut().insert(
            "idempotency-key",
            key.parse()
                .map_err(|_| FixtureError::RequestConstructionRefused)?,
        );
    }
    if let Some(etag) = if_match {
        request.headers_mut().insert(
            IF_MATCH,
            etag.parse()
                .map_err(|_| FixtureError::RequestConstructionRefused)?,
        );
    }
    Ok(request)
}

pub(super) fn assert_response(step: &ValidatedStep, document: &Value) -> Result<(), FixtureError> {
    let ActionSource::Proposal { operation, .. } = &step.action else {
        return Err(FixtureError::ResponseShapeRefused);
    };
    // A thread command answers a reviewer without Get with the review context.
    let review_document = matches!(
        *operation,
        ProposalJourneyOperation::GetReviewContext | ProposalJourneyOperation::GetReviewStatus
    ) || matches!(
        *operation,
        ProposalJourneyOperation::Message | ProposalJourneyOperation::ReadMessages
    ) && document.get("context").is_some();
    if !review_document
        && (document["actionId"].as_str() != step.action_id.as_deref()
            || document["id"]
                .as_str()
                .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
            || !matches!(
                document["state"].as_str(),
                Some("draft" | "submitted" | "applied" | "cancelled" | "rejected")
            ))
    {
        return Err(FixtureError::ResponseShapeRefused);
    }
    if step
        .expect
        .fields
        .iter()
        .any(|(key, value)| document.get(key) != Some(value))
    {
        return Err(FixtureError::ExpectationMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> CompiledRegistry {
        let source = parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/facility/registry.yaml"
        ))
        .unwrap();
        compile_project_with_assets(
            &source,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "plans/correct-address.rhai".to_owned(),
                bytes: include_bytes!(
                    "../../../../products/breg/examples/facility/plans/correct-address.rhai"
                )
                .to_vec(),
            }],
            CompileProfile::Authoring,
        )
        .unwrap()
    }

    #[test]
    fn canonical_proposal_journey_validates_and_builds_only_public_requests() {
        let registry = registry();
        let suite = validate_fixture_journeys(
            include_bytes!("../../../../products/breg/examples/facility/tests/journeys.yaml"),
            &registry,
        )
        .unwrap();
        assert!(suite.journeys[0]
            .steps
            .iter()
            .any(|step| matches!(step.action, ActionSource::Proposal { .. })));
        let start = suite.journeys[0]
            .steps
            .iter()
            .find(|step| step.id == "start-deactivation")
            .unwrap();
        let record = uuid::Uuid::new_v4();
        let observations = BTreeMap::from([(
            "facility".to_owned(),
            Observation {
                kind: ObservationKind::Record {
                    record_id: record.to_string(),
                    etag: "\"record-1\"".to_owned(),
                },
            },
        )]);
        let request =
            fixture_request("canonical", start, &observations, "synthetic-token").unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(
            request.uri().path(),
            "/v1/actions/deactivate-facility/proposals"
        );
        assert_eq!(
            request.uri().query(),
            Some("accessProfile=facility-correction-author")
        );
    }

    #[tokio::test]
    async fn apply_uses_applier_conditions_and_the_captured_frozen_submission() {
        let suite = validate_fixture_journeys(
            include_bytes!("../../../../products/breg/examples/facility/tests/journeys.yaml"),
            &registry(),
        )
        .unwrap();
        let apply = suite.journeys[0]
            .steps
            .iter()
            .find(|step| step.id == "apply-deactivation")
            .unwrap();
        let id = uuid::Uuid::new_v4();
        let observations = BTreeMap::from([
            (
                "deactivation-submitted".to_owned(),
                Observation {
                    kind: ObservationKind::Proposal {
                        document: json!({"id":id,"submissionVersion":1,"effectDigest":"frozen-effects"}),
                        etag: "\"author-condition\"".to_owned(),
                    },
                },
            ),
            (
                "deactivation-for-apply".to_owned(),
                Observation {
                    kind: ObservationKind::Proposal {
                        document: json!({"id":id}),
                        etag: "\"applier-condition\"".to_owned(),
                    },
                },
            ),
        ]);
        let request =
            fixture_request("canonical", apply, &observations, "synthetic-token").unwrap();
        assert_eq!(request.headers()[IF_MATCH], "\"applier-condition\"");
        let bytes = axum::body::to_bytes(request.into_body(), 4096)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            json!({"submissionVersion":1,"effectDigest":"frozen-effects"})
        );
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "tests edit a checked-in synthetic authored journey to assert refusals"
    )]
    fn proposal_journeys_refuse_approval_injection_and_record_alias_confusion() {
        let registry = registry();
        let bytes =
            include_bytes!("../../../../products/breg/examples/facility/tests/journeys.yaml");
        let original: Value = serde_norway::from_slice(bytes).unwrap();
        let mut changed = original.clone();
        let steps = changed["journeys"][0]["steps"].as_array_mut().unwrap();
        let start = steps
            .iter_mut()
            .find(|step| step["id"] == "start-deactivation")
            .unwrap();
        start["request"]["transition"] = json!("approve");
        assert!(
            validate_fixture_journeys(&serde_json::to_vec(&changed).unwrap(), &registry).is_err()
        );
        let mut changed = original;
        let steps = changed["journeys"][0]["steps"].as_array_mut().unwrap();
        let submit = steps
            .iter_mut()
            .find(|step| step["id"] == "submit-deactivation")
            .unwrap();
        submit["request"]["proposalCapture"] = json!("facility");
        assert!(
            validate_fixture_journeys(&serde_json::to_vec(&changed).unwrap(), &registry).is_err()
        );
    }

    const AUTOMATIC_PROJECT: &[u8] =
        include_bytes!("../../tests/fixtures/automatic-application/project.yaml");
    const AUTOMATIC_JOURNEYS: &[u8] =
        include_bytes!("../../tests/fixtures/automatic-application/journeys.yaml");

    fn automatic_registry() -> CompiledRegistry {
        compile_project_with_assets(
            &parse_project_yaml(AUTOMATIC_PROJECT).unwrap(),
            &[],
            &[],
            CompileProfile::Authoring,
        )
        .unwrap()
    }

    fn step<'a>(suite: &'a ValidatedFixtureJourneys, id: &str) -> &'a ValidatedStep {
        suite
            .journeys
            .iter()
            .flat_map(|journey| &journey.steps)
            .find(|step| step.id == id)
            .unwrap()
    }

    #[test]
    fn a_get_step_may_wait_and_capture_the_record_its_effect_wrote() {
        let suite = validate_fixture_journeys(AUTOMATIC_JOURNEYS, &automatic_registry()).unwrap();
        let wait = step(&suite, "await-application");
        assert_eq!(wait_seconds(wait), Some(10));
        // Result links carry no effect ID, so the capture is held by the
        // effect's Record type, which names that effect alone.
        assert_eq!(
            wait.capture_results,
            BTreeMap::from([("note".to_owned(), "filed-note".to_owned())])
        );
        assert_eq!(wait_seconds(step(&suite, "submit-note")), None);
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "tests edit a checked-in synthetic authored journey to assert refusals"
    )]
    fn waits_and_result_captures_are_refused_where_they_cannot_hold() {
        let registry = automatic_registry();
        let original: Value = serde_norway::from_slice(AUTOMATIC_JOURNEYS).unwrap();
        let refused = |step_id: &str, edit: &dyn Fn(&mut Value)| {
            let mut changed = original.clone();
            let step = changed["journeys"][0]["steps"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|step| step["id"] == step_id)
                .unwrap();
            edit(step);
            validate_fixture_journeys(&serde_json::to_vec(&changed).unwrap(), &registry).is_err()
        };
        // Only a Get waits; a command is never repeated.
        assert!(refused("submit-note", &|step| step["request"]
            ["waitSeconds"] =
            json!(5)));
        // The wait is bounded at one minute and is never zero.
        for bound in [0, 61] {
            assert!(refused("await-application", &|step| step["request"]
                ["waitSeconds"] =
                json!(bound)));
        }
        // A wait needs fields to wait for, and a success to read them from.
        assert!(refused("await-application", &|step| {
            step["expect"].as_object_mut().unwrap().remove("fields");
        }));
        assert!(refused("await-application", &|step| {
            step["expect"] =
                json!({"outcome": "refusal", "status": 404, "problemCode": "resource.not-found"});
            step.as_object_mut().unwrap().remove("captureResults");
        }));
        // A result capture names one of the Action's effects, on a read or
        // apply response that carries the application.
        assert!(refused("await-application", &|step| step
            ["captureResults"] =
            json!({"unknown-effect": "filed-note"})));
        assert!(refused("submit-note", &|step| step["captureResults"] =
            json!({"note": "filed-note"})));
        // A captured alias is unique in the journey.
        assert!(refused("await-application", &|step| step
            ["captureResults"] =
            json!({"filed": "draft"})));
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "tests edit a checked-in synthetic authored project to assert refusals"
    )]
    fn two_effects_on_one_record_type_cannot_be_told_apart_in_the_result_links() {
        let mut project: Value = serde_norway::from_slice(AUTOMATIC_PROJECT).unwrap();
        project["actions"]["file-note"]["plan"]["effects"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "copy", "target": {"recordType": "note"}, "operation": "create", "set": {"body": {"fromInput": "body"}}}));
        let registry = compile_project_with_assets(
            &crate::contract::parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap(),
            &[],
            &[],
            CompileProfile::Authoring,
        )
        .unwrap();
        let Err(FixtureError::StepFailed { error, .. }) =
            validate_fixture_journeys(AUTOMATIC_JOURNEYS, &registry)
        else {
            panic!("an ambiguous result capture is refused");
        };
        assert!(
            matches!(&*error, FixtureError::StepRefused(refusal)
                if refusal.code == "breg.journeys.result-ambiguous"
                    && refusal.pointer == "/captureResults/filed"),
            "{error:?}"
        );
    }

    #[test]
    fn a_result_capture_takes_the_link_for_its_effects_record_type() {
        let suite = validate_fixture_journeys(AUTOMATIC_JOURNEYS, &automatic_registry()).unwrap();
        let wait = step(&suite, "await-application");
        let record = uuid::Uuid::new_v4();
        let mut observations = BTreeMap::new();
        capture_results(
            wait,
            &json!({"application": {"resultLinks": [
                {"recordType": "note", "recordId": record, "revision": 1}
            ]}}),
            &mut observations,
        )
        .unwrap();
        let ObservationKind::Record { record_id, .. } = &observations["filed-note"].kind else {
            panic!("a result capture is a record observation");
        };
        assert_eq!(record_id, &record.to_string());
        for document in [
            json!({}),
            json!({"application": {"resultLinks": []}}),
            json!({"application": {"resultLinks": [
                {"recordType": "other", "recordId": record, "revision": 1}
            ]}}),
            json!({"application": {"resultLinks": [
                {"recordType": "note", "recordId": "not-a-uuid", "revision": 1}
            ]}}),
        ] {
            assert!(capture_results(wait, &document, &mut BTreeMap::new()).is_err());
        }
    }

    #[test]
    fn the_starter_journeys_wait_for_their_automatic_registration() {
        let registry = compile_project_with_assets(
            &parse_project_yaml(include_bytes!(
                "../../../../products/breg/examples/minimal/registry.yaml"
            ))
            .unwrap(),
            &[],
            &[],
            CompileProfile::Authoring,
        )
        .unwrap();
        let suite = validate_fixture_journeys(
            include_bytes!("../../../../products/breg/examples/minimal/tests/journeys.yaml"),
            &registry,
        )
        .unwrap();
        assert!(wait_seconds(step(&suite, "await-registration")).is_some());
    }

    const MESSAGE_PROJECT: &[u8] =
        include_bytes!("../../tests/fixtures/message-journeys/project.yaml");

    const MESSAGE_JOURNEY: &[u8] =
        include_bytes!("../../tests/fixtures/message-journeys/journeys.yaml");

    fn message_registry() -> CompiledRegistry {
        crate::compiler::compile_project(
            &parse_project_yaml(MESSAGE_PROJECT).unwrap(),
            &[],
            CompileProfile::Authoring,
        )
        .unwrap()
    }

    fn message_step<'a>(suite: &'a ValidatedFixtureJourneys, id: &str) -> &'a ValidatedStep {
        suite.journeys[0]
            .steps
            .iter()
            .find(|step| step.id == id)
            .unwrap()
    }

    #[tokio::test]
    async fn message_journeys_write_through_the_thread_route_and_read_through_the_newest_message() {
        let registry = message_registry();
        let suite = validate_fixture_journeys(MESSAGE_JOURNEY, &registry).unwrap();
        let id = uuid::Uuid::new_v4();
        let newest = uuid::Uuid::new_v4();
        let observations = BTreeMap::from([
            (
                "office-view".to_owned(),
                Observation {
                    kind: ObservationKind::Proposal {
                        document: json!({"id":id}),
                        etag: "\"office-condition\"".to_owned(),
                    },
                },
            ),
            (
                "applicant-view".to_owned(),
                Observation {
                    kind: ObservationKind::Proposal {
                        document: json!({"id":id,"messages":{"items":[{"id":newest},{"id":uuid::Uuid::new_v4()}]}}),
                        etag: "\"applicant-condition\"".to_owned(),
                    },
                },
            ),
        ]);

        let write = fixture_request(
            "thread",
            message_step(&suite, "office-writes"),
            &observations,
            "synthetic-token",
        )
        .unwrap();
        assert_eq!(write.method(), Method::POST);
        assert_eq!(write.uri().path(), format!("/v1/proposals/{id}/messages"));
        assert_eq!(write.uri().query(), Some("accessProfile=office"));
        assert_eq!(write.headers()[IF_MATCH], "\"office-condition\"");
        assert!(write.headers().contains_key("idempotency-key"));
        let bytes = axum::body::to_bytes(write.into_body(), 4096).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, json!({"text":"Please add the full address."}));

        let read = fixture_request(
            "thread",
            message_step(&suite, "applicant-reads"),
            &observations,
            "synthetic-token",
        )
        .unwrap();
        assert_eq!(read.method(), Method::POST);
        assert_eq!(
            read.uri().path(),
            format!("/v1/proposals/{id}/messages/read")
        );
        // Mark-read only moves the reader's side forward: no condition, no key.
        assert!(!read.headers().contains_key(IF_MATCH));
        assert!(!read.headers().contains_key("idempotency-key"));
        let bytes = axum::body::to_bytes(read.into_body(), 4096).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, json!({"through":newest}));
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "tests edit an inline synthetic journey to assert refusals"
    )]
    fn message_steps_take_text_only_where_they_write_and_need_the_grant() {
        let registry = message_registry();
        let original: Value = serde_norway::from_slice(MESSAGE_JOURNEY).unwrap();
        let edit = |id: &str, change: &dyn Fn(&mut Value)| {
            let mut changed = original.clone();
            let step = changed["journeys"][0]["steps"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|step| step["id"] == id)
                .unwrap();
            change(step);
            validate_fixture_journeys(&serde_json::to_vec(&changed).unwrap(), &registry)
        };
        // A message without text, text on a step that writes none, and a
        // mark-read that names a key are each refused.
        assert!(edit("office-writes", &|step| {
            step["request"].as_object_mut().unwrap().remove("text");
        })
        .is_err());
        assert!(edit("applicant-view", &|step| {
            step["request"]["text"] = json!("Not a message");
        })
        .is_err());
        assert!(edit("applicant-reads", &|step| {
            step["request"]["idempotencyKey"] = json!("read-once");
        })
        .is_err());
        // The applicant's grant holds message; a profile without it cannot
        // be named for a message step.
        assert!(edit("office-writes", &|step| {
            step["accessProfile"] = json!("missing-profile");
        })
        .is_err());
    }

    #[test]
    fn proposal_unknown_members_use_positioned_closed_union_diagnostics() {
        let bytes = b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys:\n  - id: example\n    steps:\n      - id: start\n        action: deactivate-facility\n        accessProfile: facility-correction-author\n        claims: {principal: example}\n        request:\n          type: proposal\n          transition: start\n          approve: true\n        expect: {outcome: success, status: 201}\n";
        let Err(FixtureError::JourneyDocument(report)) = read_journey_document(bytes) else {
            panic!("unknown Proposal member must be refused by the shared reader");
        };
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "config.unknown-key")
            .unwrap();
        assert_eq!(diagnostic.path, "/journeys/0/steps/0/request/approve");
        assert!(diagnostic.source.is_some());
    }
}
