// SPDX-License-Identifier: Apache-2.0

use crate::*;
use axum::{
    body::Bytes,
    extract::{rejection::QueryRejection, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use registry_platform_authcommon::{parse_bearer_token, validate_compact_access_token};
use registry_platform_hooks::{
    receiver::DeliveryFreshness, verify_hook_delivery, DeliveryKeys, EventSubject, HookDelivery,
};
use registry_platform_httpsec as http;
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_BODY, READY_PATH};
use registry_platform_metrics::{Exposition, MetricKind, CONTENT_TYPE};
use registry_platform_oidc::{
    call_context::{CallContextVerifier, VerifiedCallContext},
    caller_kind, ActorKind, ClaimNames, DeclaredKinds, TokenVerifier,
};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, PoisonError},
    time::{Duration, Instant, SystemTime},
};

pub struct Machine {
    pub role: String,
    pub scopes: BTreeMap<String, Permission>,
    /// The operator trusts this service to start a flow for a signed-in person.
    pub may_name_person: bool,
    /// The operator says that this is Session, calling for the people on its
    /// pages. Each of its calls must prove one of them.
    pub page_calls: bool,
}

/// Session's signed call context, for the one audience of this runtime.
pub struct CallContext {
    pub verifier: CallContextVerifier,
    pub audience: String,
}

/// A verified service, with the exact token that a call context must name.
struct Authenticated<'a> {
    principal: Principal,
    caller: VerifiedCaller,
    machine: &'a Machine,
    bearer: &'a str,
    /// The person who calls, when the service is Session for its pages. The
    /// principal is then this person and not the service.
    page: Option<admission::PagePerson>,
}

pub struct Api {
    pub flow: Flow,
    pub verifier: TokenVerifier,
    /// Without it a call context is ignored and no start names a person.
    pub call_context: Option<CallContext>,
    /// What the operator declares about the kind of a caller.
    pub declared: DeclaredKinds,
    pub machines: BTreeMap<String, Machine>,
    pub hooks: BTreeMap<String, HookSource>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HookField {
    Reference,
    Id,
    Revision,
    Data(String),
    RecordValue(String),
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HookSubject {
    /// Compatibility with installed v1 hooks and their archived producer proof.
    Record,
    /// V2 reads predecessor evidence only from this operator-selected field.
    BoundRecord {
        predecessor: Option<String>,
    },
    Proposal {
        action_id: String,
    },
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookSource {
    pub subject: HookSubject,
    #[serde(skip)]
    pub keys: DeliveryKeys,
    pub source: String,
    pub event_type: String,
    pub schema: String,
    pub replay_seconds: i64,
    pub object_type: String,
    pub projection: BTreeMap<String, HookField>,
}

pub struct Event {
    pub id: String,
    pub input: Value,
    pub reference: Reference,
    pub producer: VerifiedEvent,
}

// Called only after the exact source, event type, schema, subject and
// delivery have been verified. Other record events may reuse the field name.
fn submission_predecessor(
    source: &HookSource,
    e: &registry_platform_hooks::HookEnvelope,
) -> Result<Predecessor> {
    match &source.subject {
        HookSubject::Proposal { .. } => return Ok(Predecessor::Absent),
        HookSubject::BoundRecord { predecessor } => {
            if e.data["recordType"] != source.object_type
                || e.data["revision"].as_i64() != Some(e.subject.revision())
            {
                return Err(Error::Invalid);
            }
            return match predecessor {
                Some(field) if e.data["trigger"] == "patched" => predecessor_field(e, field),
                Some(_) => Err(Error::Invalid),
                None => Ok(Predecessor::Absent),
            };
        }
        HookSubject::Record => {}
    }
    legacy_predecessor(e)
}

// Changing the proof for an existing delivery invalidates its replay digest.
fn legacy_predecessor(e: &registry_platform_hooks::HookEnvelope) -> Result<Predecessor> {
    // The schema fingerprint fixes the field type, nullability, trigger
    // and exact projection. A different contract needs its own validation.
    const SCHEMA: &str = concat!(
        "urn:breg:event-schema:events:application:application_submitted:sha256:",
        "7fe44e0714de1ae5bab6c3752aac45a67dc92c6fa14222baa7f8940092e62041"
    );
    if !matches!(e.subject, EventSubject::Record { .. })
        || e.event_type != "application_submitted"
        || e.dataschema != SCHEMA
    {
        return Ok(Predecessor::Absent);
    }
    let revision = e.subject.revision();
    if e.data["recordType"] != "application"
        || e.data["trigger"] != "patched"
        || e.data["revision"].as_i64() != Some(revision)
    {
        return Err(Error::Invalid);
    }
    predecessor_field(e, "replaces-revision")
}

fn predecessor_field(
    e: &registry_platform_hooks::HookEnvelope,
    field: &str,
) -> Result<Predecessor> {
    let revision = e.subject.revision();
    let Some(values) = e.data.get("values") else {
        return Ok(Predecessor::Absent);
    };
    match values.as_object().ok_or(Error::Invalid)?.get(field) {
        None => Ok(Predecessor::Absent),
        Some(Value::Null) => Ok(Predecessor::FirstSubmission),
        Some(value) => value
            .as_i64()
            .filter(|prior| (1..revision).contains(prior))
            .map(Predecessor::Revision)
            .ok_or(Error::Invalid),
    }
}

/// Verify the supplied bytes, then project only installed fields. An alias
/// in the event cannot choose a recipient, credential, service role or schema.
pub fn verify_event(source: &HookSource, headers: &HeaderMap, body: &[u8]) -> Result<Event> {
    let now = SystemTime::now();
    let verified = verify_hook_delivery(
        HookDelivery {
            keys: &source.keys,
            body,
            headers: headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
        },
        DeliveryFreshness::default_at(now),
    )
    .map_err(|_unverified_hook| Error::Unauthenticated)?;
    let e = verified.envelope;
    let age = chrono::DateTime::<chrono::Utc>::from(now).timestamp() - e.time.unix_timestamp();
    if e.source != source.source
        || e.event_type != source.event_type
        || e.dataschema != source.schema
        || source.object_type.is_empty()
        || !match (&source.subject, &e.subject) {
            (
                HookSubject::Record | HookSubject::BoundRecord { .. },
                EventSubject::Record { .. },
            ) => true,
            (
                HookSubject::Proposal { action_id },
                EventSubject::Proposal {
                    proposal_reference,
                    proposal_revision,
                },
            ) => {
                !action_id.is_empty()
                    && e.data.get("actionId").and_then(Value::as_str) == Some(action_id)
                    && e.data.get("revision").and_then(Value::as_i64) == Some(*proposal_revision)
                    && e.data
                        .get("submissionVersion")
                        .and_then(Value::as_u64)
                        .is_some_and(|v| v > 0)
                    && e.data
                        .get("proposalId")
                        .and_then(Value::as_str)
                        .and_then(|s| uuid::Uuid::parse_str(s).ok())
                        .is_some_and(|id| *proposal_reference == format!("/v1/proposals/{id}"))
            }
            _ => false,
        }
        || !(0..=source.replay_seconds).contains(&age)
        || !e.data.is_object()
        || source.projection.is_empty()
    {
        return Err(Error::Denied);
    }
    let predecessor = submission_predecessor(source, &e)?;
    let mut input = json!({});
    for (name, selection) in &source.projection {
        input[name] = match selection {
            HookField::Data(k) => e
                .data
                .get(k)
                .filter(|v| !v.is_null())
                .cloned()
                .ok_or(Error::Invalid)?,
            HookField::RecordValue(k) => e
                .data
                .get("values")
                .and_then(Value::as_object)
                .and_then(|values| values.get(k))
                .filter(|v| v.is_boolean() || v.is_string() || v.is_number())
                .cloned()
                .ok_or(Error::Invalid)?,
            HookField::Reference => json!(e.subject.reference()),
            HookField::Id => json!(e.id),
            HookField::Revision => json!(e.subject.revision()),
        };
    }
    // Keep correlation fields only from a signed submitted transition.
    // Legacy envelopes lacking it retain their exact prior projection.
    let submit = matches!(source.subject, HookSubject::Proposal { .. })
        && e.event_type == "proposal.submitted"
        && e.data["transition"] == "submitted"
        && e.data["state"] == "submitted";
    let reference = Reference {
        source: e.source,
        object_type: source.object_type.clone(),
        reference: e.subject.reference().to_owned(),
    };
    Ok(Event {
        id: e.id.clone(),
        input,
        producer: VerifiedEvent {
            predecessor,
            submission_version: submit
                .then(|| {
                    e.data["submissionVersion"]
                        .as_u64()
                        .and_then(|v| u32::try_from(v).ok())
                })
                .flatten(),
            action_revision: submit
                .then(|| e.data["actionRevision"].as_str().map(str::to_owned))
                .flatten(),
            effect_digest: submit
                .then(|| e.data["effectDigest"].as_str().map(str::to_owned))
                .flatten(),
            source: reference.source.clone(),
            event_id: e.id.clone(),
            event_type: e.event_type,
            schema: e.dataschema,
            object_type: reference.object_type.clone(),
            reference: reference.reference.clone(),
            revision: e.subject.revision(),
            digest: model::digest(&decode(body)?)?,
            action_id: match &source.subject {
                HookSubject::Proposal { action_id } => Some(action_id.clone()),
                HookSubject::Record | HookSubject::BoundRecord { .. } => None,
            },
        },
        reference,
    })
}

impl Api {
    /// The caller of a route that no page may use.
    async fn caller(&self, headers: &HeaderMap) -> Result<Principal> {
        Ok(self.authenticate(headers, None).await?.principal)
    }

    /// The verified context of this one call. A context that is present and
    /// wrong refuses the call, whoever the service is.
    fn context(&self, headers: &HeaderMap, bearer: &str) -> Result<Option<VerifiedCallContext>> {
        match &self.call_context {
            Some(expected) => expected
                .verifier
                .verify_optional_header(headers, &expected.audience, bearer)
                .map_err(|_private_verification_detail| Error::CallContextInvalid),
            None => Ok(None),
        }
    }

    /// Everything that this call proves about its start.
    fn evidence(
        &self,
        headers: &HeaderMap,
        found: Authenticated<'_>,
    ) -> Result<admission::Evidence> {
        if let Some(page) = found.page {
            return Ok(admission::Evidence::page(found.caller, page));
        }
        let context = self.context(headers, found.bearer)?;
        let person = context.as_ref().and_then(VerifiedCallContext::person);
        if person.is_some_and(|person| person.person_roles.is_some()) {
            // Session signs the roles only for its own page calls.
            return Err(Error::PersonNotAllowed);
        }
        let applicant =
            admission::Applicant::judge(found.machine.may_name_person, context.as_ref())?;
        Ok(admission::Evidence::machine(found.caller, applicant))
    }

    /// `page` is the permission that a page needs on this route. Without it the
    /// route refuses every page.
    async fn authenticate<'a>(
        &'a self,
        headers: &'a HeaderMap,
        page: Option<Permission>,
    ) -> Result<Authenticated<'a>> {
        let value = http::single_header(headers, "authorization")
            .map_err(|_ambiguous_authorization| Error::Unauthenticated)?
            .ok_or(Error::Unauthenticated)?;
        let bearer =
            parse_bearer_token(value).map_err(|_invalid_bearer_syntax| Error::Unauthenticated)?;
        validate_compact_access_token(bearer)
            .map_err(|_invalid_token_shape| Error::Unauthenticated)?;
        let token = self
            .verifier
            .verify_with_peer_policy(
                bearer,
                registry_platform_httputil::PeerPolicy::from_posture(self.flow.db.posture()),
            )
            .await
            .map_err(|_private_verification_detail| Error::Unauthenticated)?;
        let id = token
            .matched_client_id()
            .map_err(|_unverified_client_claim| Error::Denied)?
            .ok_or(Error::Denied)?;
        let machine = self.machines.get(id).ok_or(Error::Denied)?;
        let kind = caller_kind(
            &self.declared,
            Some(id),
            &token.claims,
            &ClaimNames::default(),
        )
        .map_err(|_unverified_actor_kind| Error::Denied)?;
        match kind.kind() {
            Some(ActorKind::Service) => {}
            Some(ActorKind::Human | ActorKind::Agent) => return Err(Error::Denied),
            None => {
                tracing::warn!(
                    client = id,
                    "Refused a token that does not say whether its caller is a service. \
                     Let the issuer add registry_actor_kind, or declare the client in \
                     authentication.clientActorKinds"
                );
                return Err(Error::Denied);
            }
        }
        let issuer = token.claims.iss.as_deref().ok_or(Error::Denied)?;
        let permissions = token
            .scopes
            .iter()
            .filter_map(|s| machine.scopes.get(s).copied())
            .collect::<Vec<_>>();
        if permissions.is_empty() {
            return Err(Error::Denied);
        }
        let subject = token
            .claims
            .sub
            .as_deref()
            .filter(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
            .ok_or(Error::Denied)?;
        let caller = VerifiedCaller {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
        };
        if machine.page_calls {
            // Flow sees one service for everybody, so the caller is the person
            // whom Session proves. Without a proof there is no caller.
            if !page.is_some_and(|needed| permissions.contains(&needed)) {
                return Err(Error::Denied);
            }
            let context = self
                .context(headers, bearer)?
                .ok_or(Error::CallContextInvalid)?;
            let person = admission::PagePerson::prove(&context)?;
            return Ok(Authenticated {
                principal: Principal {
                    subject: person.subject.clone(),
                    role: PAGE_ROLE.into(),
                    permissions,
                },
                caller,
                machine,
                bearer,
                page: Some(person),
            });
        }
        if machine.role.contains(':') || machine.role.is_empty() {
            return Err(Error::Denied);
        }
        let actor = if subject == id {
            model::identity(b"flow-machine-v1", &[issuer, id])
        } else {
            model::identity(b"flow-machine-subject-v1", &[issuer, id, subject])
        };
        Ok(Authenticated {
            principal: Principal {
                subject: actor,
                role: machine.role.clone(),
                permissions,
            },
            caller,
            machine,
            bearer,
            page: None,
        })
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(HEALTH_PATH, get(health))
            .route(READY_PATH, get(ready))
            .route(LOOKUP, post(lookup))
            .route(OWN, get(own))
            .route(STATUS, get(status))
            .route_layer(axum::middleware::map_response(no_store))
            .route(START, post(start))
            .route(EVENT, post(event))
            .route(HOOK, post(hook))
            .route(COMMAND, post(command))
            .route(WAKE, post(wake))
            .route(SCHEDULE_HISTORY, post(schedule_history))
            .route(METRICS, get(metrics))
            .route(CAPABILITIES, get(capabilities))
            .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
            .layer(http::security_headers(
                http::CspBuilder::deny_by_default(),
                self.flow.db.posture(),
            ))
            .with_state(self)
    }

    /// The same embedded worker is used by the standalone binary and
    /// integrations that install additional owner implementations.
    pub async fn serve(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        interval: Duration,
        margin: Duration,
    ) -> Result<()> {
        self.serve_configured(listener, interval, margin, None)
            .await
    }

    pub(crate) async fn serve_configured(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        interval: Duration,
        margin: Duration,
        placement: Option<registry_platform_config::PrivateListenerConfig>,
    ) -> Result<()> {
        let bound = listener
            .local_addr()
            .map_err(|_private_listener_address| Error::Invalid)?;
        // Embedded callers without an operator declaration stay loopback-only.
        let permitted = match placement {
            None => bound.ip().is_loopback(),
            Some(config) => {
                config.bind.socket_addr() == bound
                    && config.is_valid()
                    && (self.flow.db.posture() == Posture::Production || bound.ip().is_loopback())
            }
        };
        if interval.is_zero() || !permitted {
            return Err(Error::Invalid);
        }
        let stop = http::shutdown_signal().map_err(Error::io_unavailable)?;
        let engine = Engine::start(self.flow.clone(), margin).await?;
        let (stopping, stopped) = tokio::sync::oneshot::channel();
        let stop = async move {
            stop.await;
            // Without a receiver the worker has already ended.
            let _ = stopping.send(());
        };
        let drained = async {
            match stopped.await {
                Ok(()) => tokio::time::sleep(DRAIN).await,
                Err(_listener_ended) => std::future::pending().await,
            }
        };
        let serve = axum::serve(listener, self.router()).with_graceful_shutdown(stop);
        let result = tokio::select! {
            outcome = std::future::IntoFuture::into_future(serve) => {
                outcome.map_err(Error::io_unavailable)
            }
            () = drained => Ok(()),
            never = recover(&engine, interval) => match never {},
        };
        engine.stop().await?;
        result
    }
}

/// The role of a person on a page in the ledger. No machine role holds a colon,
/// so it never matches one that a flow admits.
pub(crate) const PAGE_ROLE: &str = "page:person";

/// Requests still open this long after a stop signal lose their connection.
/// Together with the engine's own grace this stays below ten seconds.
const DRAIN: Duration = Duration::from_secs(3);

/// Repeats the recovery sweep beside the listener until the service stops.
/// The next sweep takes up everything that a failed one did not reach.
async fn recover(engine: &Engine, interval: Duration) -> std::convert::Infallible {
    const REPEAT: Duration = Duration::from_secs(60);
    let mut sweep = tokio::time::interval(interval);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing: Option<(Instant, Instant)> = None;
    let mut incomplete: Option<Instant> = None;
    loop {
        sweep.tick().await;
        let began = Instant::now();
        let work = engine.sweep();
        tokio::pin!(work);
        let outcome = loop {
            match tokio::time::timeout(REPEAT, &mut work).await {
                Ok(outcome) => break outcome,
                Err(_still_running) => tracing::warn!(
                    seconds = began.elapsed().as_secs(),
                    "The recovery sweep is still running"
                ),
            }
        };
        if let Ok(report) = &outcome {
            if report.unavailable + report.stalled > 0
                && incomplete.is_none_or(|logged| logged.elapsed() >= REPEAT)
            {
                tracing::warn!(
                    unavailable = report.unavailable,
                    stalled = report.stalled,
                    stalled_seconds = report.stalled_seconds,
                    "The recovery sweep left work behind and will try it again"
                );
                incomplete = Some(Instant::now());
            }
        }
        match (outcome, failing) {
            (Ok(_), None) => {}
            (Ok(_), Some((since, _))) => {
                tracing::warn!(
                    failed_seconds = since.elapsed().as_secs(),
                    "The recovery sweep succeeds again"
                );
                failing = None;
            }
            (Err(_), Some((_, logged))) if logged.elapsed() < REPEAT => {}
            (Err(error), earlier) => {
                let now = Instant::now();
                tracing::warn!(code = %error, "The recovery sweep failed and will be repeated");
                failing = Some((earlier.map_or(now, |(since, _)| since), now));
            }
        }
    }
}

pub const START: &str = "/v1/flows/{flow}/runs";
pub const EVENT: &str = "/v1/triggers/{trigger}/events";
pub const HOOK: &str = "/v1/triggers/{trigger}/hooks";
pub const LOOKUP: &str = "/v1/runs/lookup";
pub const OWN: &str = "/v1/runs";
pub const STATUS: &str = "/v1/runs/{run}";
pub const COMMAND: &str = "/v1/runs/{run}/commands";
pub const SCHEDULE_HISTORY: &str = "/v1/schedules/history";
pub const WAKE: &str = "/v1/runs/{run}/wake";
pub const METRICS: &str = "/metrics";
pub const CAPABILITIES: &str = "/v1/capabilities";

async fn health() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], HEALTH_BODY)
}

async fn ready(State(api): State<Arc<Api>>) -> Result<impl IntoResponse> {
    // Keep probes bounded even when every connection is busy. Expose no
    // database, audit destination or package details on this public route.
    match tokio::time::timeout(Duration::from_secs(1), api.flow.ready()).await {
        Ok(Ok(())) => Ok((
            [(header::CONTENT_TYPE, "application/json")],
            ready_body(&api.flow.owner.not_serving()),
        )),
        _ => Err(Error::Unavailable),
    }
}

/// Flow is ready while a connection cannot be used, because all other steps go
/// on. The answer says so without a name, as this route is public.
fn ready_body(waiting: &[NotServing]) -> &'static str {
    if waiting.is_empty() {
        READY_BODY
    } else {
        r#"{"status":"ready","connections":"incomplete"}"#
    }
}

fn write_not_serving(view: &mut Exposition, waiting: &[NotServing]) -> Result<()> {
    const NAME: &str = "flow_connection_not_serving";
    view.header(
        NAME,
        Some("Operations that wait for the first right check of their owner"),
        MetricKind::Gauge,
    )
    .map_err(|_invalid_metric_definition| Error::Unavailable)?;
    for one in waiting {
        let (connection, operation) = one
            .operation
            .split_once('.')
            .unwrap_or((one.operation.as_str(), ""));
        view.sample(
            NAME,
            &[
                ("connection", connection),
                ("operation", operation),
                ("cause", one.cause),
            ],
            1_i64,
        )
        .map_err(|_invalid_metric_sample| Error::Unavailable)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_reconcile_names_the_reasons_and_the_steps() {
    let left = NotAsked {
        reason: "attempt-budget".into(),
        steps: vec!["read".into()],
    };
    let response = Error::NothingToAsk(vec![left]).into_response();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "flow.reconcile.nothing-to-ask");
    assert_eq!(
        body["notAsked"],
        json!([{"reason":"attempt-budget","steps":["read"]}])
    );
}

#[test]
fn a_connection_that_cannot_be_used_is_counted_and_named_only_to_operators() {
    let waiting = [NotServing {
        operation: "archive.store".into(),
        cause: "owner-unavailable",
    }];
    let body: Value = serde_json::from_str(ready_body(&waiting)).unwrap();
    assert_eq!(body, json!({"status":"ready","connections":"incomplete"}));
    assert_eq!(ready_body(&[]), READY_BODY);
    let text = |waiting: &[NotServing]| {
        let mut view = Exposition::new();
        write_not_serving(&mut view, waiting).unwrap();
        view.finish()
    };
    let sample = "flow_connection_not_serving{connection=\"archive\",operation=\"store\",cause=\"owner-unavailable\"} 1";
    assert!(text(&waiting).lines().any(|line| line == sample));
    assert!(text(&[]).lines().all(|line| line.starts_with('#')));
}

async fn start(
    State(api): State<Arc<Api>>,
    Path(trigger): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<(StatusCode, Json<Admission>), StartRefusal> {
    let found = api.authenticate(&headers, Some(Permission::Start)).await?;
    let caller = found.principal.clone();
    let evidence = api.evidence(&headers, found)?;
    let page_roles = evidence.page.as_ref().map(|page| page.roles.clone());
    let key = http::extract_idempotency_key(&headers)
        .map_err(|_invalid_idempotency_header| Error::IdempotencyKeyInvalid)?;
    if api.hooks.contains_key(&trigger) {
        return Err(Error::Denied.into());
    }
    let admitted = api
        .flow
        .admit_projected(&caller, &trigger, key, decode(&body)?, None, evidence)
        .await;
    match admitted {
        Ok(result) => Ok((StatusCode::ACCEPTED, Json(result))),
        Err(Error::Invalid) => Err(StartRefusal {
            field: api.flow.refused_input_field(
                &caller,
                page_roles.as_deref(),
                &trigger,
                &decode(&body)?,
            ),
            error: Error::Invalid,
        }),
        Err(error) => Err(error.into()),
    }
}

/// A hook handler must return an empty answer or a canonical handler message.
/// The shared admission path commits the event before either reply is sent.
async fn hook(
    api: State<Arc<Api>>,
    trigger: Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    let _ = event(api, trigger, headers, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn event(
    State(api): State<Arc<Api>>,
    Path(trigger): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Admission>)> {
    let source = api.hooks.get(&trigger).ok_or(Error::Unauthenticated)?;
    let e = verify_event(source, &headers, &body)?;
    let caller = Principal {
        subject: format!("hook:{}", source.source),
        role: format!("source:{}", source.source),
        permissions: vec![Permission::Start],
    };
    let result = api
        .flow
        .admit_projected(
            &caller,
            &trigger,
            &e.id,
            e.input,
            Some(&e.reference),
            admission::Evidence::hook(e.producer),
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(result)))
}

async fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn status(
    State(api): State<Arc<Api>>,
    Path(run): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let found = api
        .authenticate(&headers, Some(Permission::ReadOwn))
        .await?;
    let run = run.parse().map_err(|_invalid_run_id| Error::Missing)?;
    Ok(if found.page.is_some() {
        Json(api.flow.own_run(&found.principal, run).await?).into_response()
    } else {
        Json(api.flow.status(&found.principal, run).await?).into_response()
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnQuery {
    cursor: Option<String>,
}

/// The cases that the person on the page started. A program finds its cases by
/// their reference.
async fn own(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    query: std::result::Result<Query<OwnQuery>, QueryRejection>,
) -> Result<Json<OwnRuns>> {
    let found = api
        .authenticate(&headers, Some(Permission::ReadOwn))
        .await?;
    if found.page.is_none() {
        return Err(Error::Denied);
    }
    let Query(query) = query.map_err(|_may_quote_the_query| Error::Invalid)?;
    let cases = api.flow.own_runs(&found.principal, query.cursor.as_deref());
    Ok(Json(cases.await?))
}

/// Read private operator history using the same closed request envelope as run lookup.
#[derive(serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ScheduleQuery {
    pub schedule_id: registry_platform_yaml::LocalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<chrono::NaiveDate>,
}
async fn schedule_history(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<crate::schedule::History>> {
    let caller = api.caller(&headers).await?;
    let query: ScheduleQuery = serde_json::from_value(decode(&body)?)?;
    Ok(Json(
        api.flow
            .schedule_history(&caller, query.schedule_id.as_str(), query.before)
            .await?,
    ))
}

async fn lookup(State(api): State<Arc<Api>>, headers: HeaderMap, body: Bytes) -> Result<Response> {
    let caller = api.caller(&headers).await?;
    let (reference, page) = lookup_request(decode(&body)?)?;
    Ok(match page {
        None => Json(api.flow.lookup(&caller, &reference).await?).into_response(),
        Some(page) => Json(
            api.flow
                .lookup_page(&caller, &reference, page.cursor.as_deref())
                .await?,
        )
        .into_response(),
    })
}

/// A hint identifies a delivery, never its result. The authenticated
/// permission and deduplication live at the existing service boundary.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wake {
    event_id: uuid::Uuid,
}

async fn wake(
    State(api): State<Arc<Api>>,
    Path(run): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    let caller = api.caller(&headers).await?;
    let event: Wake = serde_json::from_value(decode(&body)?)?;
    if event.event_id.is_nil() {
        return Err(Error::Invalid);
    }
    api.flow
        .wake(
            &caller,
            run.parse().map_err(|_invalid_run_id| Error::Missing)?,
            &event.event_id.to_string(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn command(
    State(api): State<Arc<Api>>,
    Path(run): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Status>> {
    let caller = api.caller(&headers).await?;
    let command: Command = serde_json::from_value(decode(&body)?)?;
    Ok(Json(
        api.flow
            .command(
                &caller,
                run.parse().map_err(|_invalid_run_id| Error::Missing)?,
                &command,
            )
            .await?,
    ))
}

async fn capabilities(State(api): State<Arc<Api>>, headers: HeaderMap) -> Result<Json<Value>> {
    let caller = api.caller(&headers).await?;
    caller.require(Permission::ReadAll)?;
    api.flow
        .before(
            "capabilities",
            &api.flow.pseudonym("principal", &caller.subject)?,
        )
        .await?;
    let p = api.flow.package();
    Ok(Json(
        json!({"project":p.project,"version":p.version,"packageDigest":p.package_digest,
        "bindingRevision":p.binding_revision()?,"engineVersion":ENGINE_VERSION,
        "interpreterVersion":api.flow.interpreter_version(),"operations":p.bindings.keys().collect::<Vec<_>>(),
        "eventTriggers":api.hooks.keys().collect::<Vec<_>>() }),
    ))
}

async fn metrics(State(api): State<Arc<Api>>, headers: HeaderMap) -> Result<impl IntoResponse> {
    let caller = api.caller(&headers).await?;
    caller.require(Permission::ReadAll)?;
    api.flow
        .before(
            "metrics",
            &api.flow.pseudonym("principal", &caller.subject)?,
        )
        .await?;
    let mut view = Exposition::new();
    view.header("flow_runs", Some("Runs by state"), MetricKind::Gauge)
        .map_err(|_invalid_metric_definition| Error::Unavailable)?;
    let rows = api
        .flow
        .db
        .client()
        .await?
        .query(
            "SELECT state,count(*) FROM flow_runs GROUP BY state ORDER BY state",
            &[],
        )
        .await?;
    for row in rows {
        view.sample(
            "flow_runs",
            &[("state", row.get::<_, &str>(0))],
            row.get::<_, i64>(1),
        )
        .map_err(|_invalid_metric_sample| Error::Unavailable)?;
    }
    write_not_serving(&mut view, &api.flow.owner.not_serving())?;
    let (completed, sweep) = *api
        .flow
        .swept
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let late = api.flow.late.load(std::sync::atomic::Ordering::Relaxed);
    for (name, help, kind, value) in [
        (
            "flow_late_checks_total",
            "Checks started later than the permitted delay since this worker started",
            MetricKind::Counter,
            i64::try_from(late),
        ),
        (
            "flow_sweep_age_seconds",
            "Seconds since the last completed recovery sweep",
            MetricKind::Gauge,
            i64::try_from(completed.elapsed().as_secs()),
        ),
        (
            "flow_sweep_unavailable",
            "Steps that the last recovery sweep left to the next one",
            MetricKind::Gauge,
            i64::try_from(sweep.unavailable),
        ),
        (
            "flow_stalled_runs",
            "Runs that stand still and could not get a new execution",
            MetricKind::Gauge,
            i64::try_from(sweep.stalled),
        ),
        (
            "flow_stalled_seconds",
            "Seconds since the oldest stalled run was due",
            MetricKind::Gauge,
            Ok(sweep.stalled_seconds),
        ),
        (
            "flow_often_restarted_runs",
            "Runs that were restarted six times or more within a day",
            MetricKind::Gauge,
            i64::try_from(sweep.restarted),
        ),
        (
            "flow_unsettled_writes",
            "Writes without a usable reply that a person must check at the destination",
            MetricKind::Gauge,
            i64::try_from(sweep.unsettled),
        ),
        (
            "flow_kept_histories",
            "Ended runs whose history is due for erasure but could not be erased",
            MetricKind::Gauge,
            i64::try_from(sweep.kept),
        ),
    ] {
        view.header(name, Some(help), kind)
            .map_err(|_invalid_metric_definition| Error::Unavailable)?;
        view.sample(name, &[], value.unwrap_or(i64::MAX))
            .map_err(|_invalid_metric_sample| Error::Unavailable)?;
    }
    Ok(([(header::CONTENT_TYPE, CONTENT_TYPE)], view.finish()))
}

/// Why a run was not started. `field` is the pointer of a declared input field,
/// or empty when the input as a whole does not fit.
struct StartRefusal {
    error: Error,
    field: Option<String>,
}

impl From<Error> for StartRefusal {
    fn from(error: Error) -> Self {
        Self { error, field: None }
    }
}

impl Error {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Error::Malformed | Error::IdempotencyKeyInvalid | Error::CallContextInvalid => {
                StatusCode::BAD_REQUEST
            }
            Error::Invalid | Error::PageRequired => StatusCode::UNPROCESSABLE_ENTITY,
            Error::Unauthenticated => StatusCode::UNAUTHORIZED,
            Error::Denied
            | Error::PersonRequired
            | Error::PersonNotAllowed
            | Error::RoleRequired
            | Error::PersonActingFor
            | Error::PersonExternal => StatusCode::FORBIDDEN,
            Error::Missing => StatusCode::NOT_FOUND,
            Error::Conflict
            | Error::Changed
            | Error::EndReached
            | Error::ContextUsed
            | Error::NothingToAsk(_)
            | Error::NothingToSend => StatusCode::CONFLICT,
            Error::Incompatible
            | Error::OpenHistoryUnsupported
            | Error::HistoryUnsupported
            | Error::Unavailable
            | Error::NoToken => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Why a start was refused, in words that a portal can act on. Never a
    /// value from the request.
    fn start_detail(&self) -> Option<&'static str> {
        Some(match self {
            Error::CallContextInvalid => {
                "The Txn-Token does not belong to this call. Compare Session's origin, keys and audience for Flow with authentication.callContext and authentication.audience, and check both clocks. A context that names a person needs an identifier of its own (jti). A call for a page needs a context with the roles of the person."
            }
            Error::PersonRequired => {
                "This flow gives something to the person who applied, and the call names nobody. Start it from a page function of a signed-in person."
            }
            Error::PersonNotAllowed => {
                "This service may not start this flow for a person. The operator can set mayNamePerson for a service whose functions name the person who applied, or pageCalls for the client of Session."
            }
            Error::RoleRequired => {
                "Only people with certain roles may start this flow, and this person holds none of them. People who signed in through an outside provider hold no roles."
            }
            Error::PersonActingFor => {
                "This person acts for somebody else, and the case belongs to the person who signed in. Call without a chosen party."
            }
            Error::PersonExternal => {
                "This flow needs the person who applied. Ask the operator to check productIssuer, signInIssuer and signInExternal in the signed call from Session."
            }
            Error::ContextUsed => {
                "The Txn-Token of this call already started a case. Start another case with a new call through Session, or repeat the first start with its own Idempotency-Key."
            }
            _ => return None,
        })
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        StartRefusal::from(self).into_response()
    }
}

impl IntoResponse for StartRefusal {
    fn into_response(self) -> Response {
        let Self { error, field } = self;
        let status = error.status();
        let code = error.to_string();
        let trace = http::TraceContext::server_created();
        let mut problem = http::Problem::new(
            &format!("https://id.registrystack.org/problems/flow/{code}"),
            status.canonical_reason().unwrap_or("Flow request failed"),
            status,
        )
        .detail(if error == Error::IdempotencyKeyInvalid {
            "Send one Idempotency-Key header with 1 to 256 visible ASCII characters and no spaces."
        } else if error == Error::PageRequired {
            LOOKUP_REMEDY
        } else if let Some(detail) = error.start_detail() {
            detail
        } else if field.as_deref() == Some("") {
            "Send one JSON object with only the input fields that this flow declares."
        } else if field.is_some() {
            "Send the input field that fieldPath names with a value that this flow accepts."
        } else if error == Error::Changed {
            "The run has changed since you read its status. Read the status again, then decide. To stop a run that goes on changing, send evenIfChanged with cancel or withdraw."
        } else if error == Error::EndReached {
            "The run has reached its end, so nothing can stop it any more. Read the status for its outcome."
        } else if matches!(error, Error::NothingToAsk(_)) {
            "A reconcile would do nothing for this run, so nothing has changed. notAsked names the reason of each step that is held. Follow nextAction of the status. A run whose deadline has passed ends by itself."
        } else if error == Error::NothingToSend {
            "The run was cancelled or its deadline has passed, so Flow sends nothing more. Reconcile without sendAgain to ask the owner."
        } else if status == StatusCode::SERVICE_UNAVAILABLE {
            "Retry with the same request identity."
        } else {
            "Check current authority, the request contract and the expected revision."
        })
        .with_extra("code", json!(code))
        .with_extra("traceId", json!(trace.trace_id.as_str()));
        if let Some(field) = field.filter(|field| !field.is_empty()) {
            problem = problem.with_extra("fieldPath", json!(field));
        }
        if let Error::NothingToAsk(steps) = &error {
            problem = problem.with_extra("notAsked", json!(steps));
        }
        let mut response = problem.into_response();
        trace.apply(response.headers_mut());
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, http::bearer_challenge());
        }
        response
    }
}
