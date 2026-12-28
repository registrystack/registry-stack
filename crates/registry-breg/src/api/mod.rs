// SPDX-License-Identifier: Apache-2.0
//! HTTP surface compiled from one immutable Registry inventory.

use crate::audit::ReadRefusalReason;

mod access_log;
mod acting_for;
mod actions;
mod attachments;
mod context;
pub(crate) mod external_views;
mod gis;
mod ingestion;
mod mandate_checks;
mod metadata;
pub(crate) mod proposals;
mod record_attachments;
mod record_batch_read;
mod service;
mod statistics;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_MATCH, LINK, VARY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{middleware, Extension, Json, Router};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::{security_headers, CspBuilder};
use serde_json::{json, Map, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub(crate) use context::{Authenticated, AuthenticatedBearer};
pub use context::{
    AuthorizedActionContext, AuthorizedRequestContext, RowBoundaryOperator, VerifiedClaimValue,
    VerifiedContextError, VerifiedRequestClaims, VerifiedRowBoundary,
};
pub use mandate_checks::AdmittedMandateCheck;
pub(crate) use service::{
    cursor_query_reference_value, valid_text_search_term, CursorQueryReferenceInput,
};
pub(crate) use service::{has_value_guards_elsewhere, target_value_guards};
pub use service::{
    ActingForPartiesPage, ActingForPartiesPageInfo, ActingForPartiesRequest, ActingForParty,
    ActingForPartySource, ActingForSourceQuery, ActionRequestAttachment,
    ActionTargetConditionsInput, BatchMutationInput, CompiledLookupSelector, CompiledReadQuery,
    ConditionalMutationInput, CreateMutationInput, ExactReadSelection, HeldReadResponse,
    HeldRecordAttachment, HttpService, ImmediateActionInput, LookupSelectorValue, ReadBboxQuery,
    ReadFilterExpr, ReadFilterOperator, ReadFilterPredicate, ReadLogicalOp, ReadOrderClause,
    ReadProjectionField, ReadRuntimeIdentity, ReadServiceError, ReadSpatialQuery, ReadinessProbe,
    RecordReadKind, RecordReadRefusal, RecordReadRequest, RecordReadService, RevisionReadRefusal,
    RevisionReadRequest, RevisionReadService, ServiceFuture, SnapshotReadRequest,
    SnapshotReadService,
};

use crate::auth::{authenticate_request, RegistryAuthenticator};
use crate::contract::{
    AccessProfileSource, BoundaryOperator, FieldTypeSource, LookupValueOrigin, Operation,
    RowBoundarySource,
};
use crate::correlation::RequestCorrelation;
use crate::cursor::{
    now_unix_seconds, CursorAdapter, CursorBboxQuery, CursorBinding, CursorError, CursorFilterExpr,
    CursorFilterOperator, CursorFilterPredicate, CursorLogicalOp, CursorOrderClause,
    CursorProjectionField, CursorQueryScope, CursorRepresentation, CursorSpatialQuery,
};
use crate::idempotency::{HeldResponse, PermittedResponseHeader};
use crate::model::{
    action_targets_entity, CompiledEntity, CompiledMetadataEntity, CompiledMetadataEntry,
    CompiledQueryKind, CompiledQueryOperation, CompiledQuerySortDirection, CompiledReadPath,
    CompiledRegistry, CompiledRevisionKind, CompiledRoute, MAX_REVISION_HISTORY_RECORDS,
};
use crate::mutation::{parse_json_patch_document, BatchMutationItem, MutationError};
use crate::problem::ProblemCode;
use crate::problem_location::{BatchItemMember, RequestLocation, ReviewCompletionMember};
use crate::query as strict_query;
use crate::query_binding::CursorBindingQuery;
use crate::record_profile::{self, RecordRepresentation};
use registry_platform_authcommon::FailedCheck;
use registry_platform_oidc::call_context::ACTING_FOR_ACTOR_HEADER;
use uuid::Uuid;

use crate::artifacts::{
    access_log_path, openapi_access_log_operation, openapi_access_log_response_schema,
    openapi_components, openapi_entity_input_schema, openapi_input_schema_id, openapi_operation,
    openapi_record_attachment_operation, record_attachment_path, OpenApiAccessProfiles,
    OpenApiOperationSpec, ACCESS_LOG_RESPONSE_SCHEMA_ID,
};

const MAX_MUTATION_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_LOOKUP_BODY_BYTES: usize = 16 * 1024;
const MAX_RAW_QUERY_BYTES: usize = 16 * 1024;
const MAX_FILTER_CLAUSES: usize = 32;
const MAX_IN_VALUES: usize = 100;
const MAX_REVIEW_COMPLETION_BODY_BYTES: usize = 2048;
const REVIEW_COMPLETION_RECIPIENT_HEADER: &str = "registry-recipient-binding";

/// Construct the low-level route set for callers that already hold verified
/// claims. Production network listeners must use [`authenticated_router`].
///
/// This seam preserves focused authorization and record-kernel tests without
/// allowing request headers or query values to construct authority.
/// Inject the absolute request deadline at the same seam production startup uses.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub fn set_request_deadline_for_test(
    request: &mut axum::http::Request<axum::body::Body>,
    deadline: tokio::time::Instant,
) {
    request
        .extensions_mut()
        .insert(crate::correlation::RequestDeadline(deadline));
}

pub fn router(service: Arc<HttpService>) -> Router {
    let posture = service.posture.posture();
    route_set(Arc::clone(&service))
        .layer(middleware::from_fn(acting_for::enforce_acting_for_header))
        .merge(probe_routes(service))
        .layer(middleware::from_fn(metadata::no_store))
        .layer(middleware::from_fn(crate::correlation::observe))
        .layer(name_failed_check(posture))
        .layer(security_headers(CspBuilder::restrictive(), posture))
}

fn route_set(service: Arc<HttpService>) -> Router {
    let mut app = Router::new()
        .route("/openapi.json", get(openapi))
        .route("/v1/registry", get(registry_metadata))
        .route("/v1/schemas/{record_type_id}", get(record_schema))
        .route(
            registry_platform_oidc::mandate::MANDATE_CHECK_PATH,
            post(mandate_checks::check),
        )
        .route_layer(middleware::from_fn(acting_for::refuse_not_applicable_layer))
        .route("/v1/acting-for/parties", get(acting_for::list_parties));

    for route in &service.registry.routes().routes {
        app = match route.operation {
            Operation::Get => {
                let app = app.route(
                    &route.path,
                    get(read_dispatch).layer(Extension(route.clone())),
                );
                match route.batch_get_path() {
                    Some(path) => app.route(
                        &path,
                        post(record_batch_read::dispatch).layer(Extension(route.clone())),
                    ),
                    None => app,
                }
            }
            Operation::List => app.route(
                &route.path,
                get(read_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Lookup => app.route(
                &route.path,
                post(lookup_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Revisions if service.revisions.is_some() => app.route(
                &route.path,
                get(revision_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Snapshot if service.snapshots.is_some() => app.route(
                &route.path,
                get(snapshot_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Create if service.mutations.is_some() => app.route(
                &route.path,
                post(create_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Batch if service.mutations.is_some() => app.route(
                &route.path,
                post(batch_dispatch).layer(Extension(route.clone())),
            ),
            Operation::Patch
                if service.mutations.is_some()
                    && service
                        .registry
                        .entities()
                        .get(&route.entity_id)
                        .is_some_and(|entity| {
                            entity.mutation_mode == crate::contract::MutationMode::Mutable
                        }) =>
            {
                app.route(
                    &route.path,
                    patch(patch_dispatch).layer(Extension(route.clone())),
                )
            }
            Operation::Tombstone
                if service.mutations.is_some()
                    && service
                        .registry
                        .entities()
                        .get(&route.entity_id)
                        .is_some_and(|entity| {
                            entity.mutation_mode == crate::contract::MutationMode::Mutable
                                && entity.tombstone
                        }) =>
            {
                app.route(
                    &route.path,
                    delete(tombstone_dispatch).layer(Extension(route.clone())),
                )
            }
            _ => app,
        };
    }

    if service.mutations.is_some() {
        for route in &service.registry.actions().routes {
            app = if route.operation == Operation::Start {
                app.route(
                    &route.path,
                    post(proposals::start).layer(Extension(route.clone())),
                )
            } else {
                app.route(
                    &route.path,
                    post(actions::dispatch).layer(Extension(route.clone())),
                )
            };
        }
        app = app
            .route("/v1/proposals", get(proposals::list))
            .route(
                "/v1/proposals/review-context",
                get(proposals::review_context_batch),
            )
            .route("/v1/proposals/{proposal_id}", get(proposals::get))
            .route(
                "/v1/proposals/{proposal_id}/additional-forms/{form_id}",
                post(proposals::add_form),
            )
            .route(
                "/v1/proposals/{proposal_id}/asks/{ask_id}/answer",
                post(proposals::answer),
            )
            .route(
                "/v1/proposals/{proposal_id}/messages",
                get(proposals::messages::list).post(proposals::messages::write),
            )
            .route(
                "/v1/proposals/{proposal_id}/messages/read",
                post(proposals::messages::mark_read),
            )
            .route(
                "/v1/proposals/{proposal_id}/submissions/{submission_version}",
                get(proposals::submission),
            )
            .route(
                "/v1/proposals/{proposal_id}/review-context",
                get(proposals::review_context),
            )
            .route(
                "/v1/proposals/{proposal_id}/review-status",
                get(proposals::review_status),
            )
            .route(
                "/v1/proposals/{proposal_id}/task-grant-context",
                post(proposals::task_grant_context),
            )
            .route(
                "/v1/proposals/{proposal_id}/{operation}",
                post(proposals::transition),
            );
    }

    app.merge(access_log::routes(&service))
        .merge(attachments::routes(&service))
        .merge(record_attachments::routes(&service))
        .merge(gis::routes())
        .merge(statistics::routes(&service))
        .merge(external_views::routes(&service.registry))
        .merge(ingestion::routes(&service))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&service),
            refuse_head,
        ))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found)
        .with_state(service)
}

/// The operational probes return no registry data. They sit outside both the
/// bearer admission layer, so an orchestrator probes without a credential, and
/// the HEAD refusal, so probe tooling may still send HEAD to them.
fn probe_routes(service: Arc<HttpService>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route_layer(middleware::from_fn(
            |request: axum::extract::Request, next: middleware::Next| async move {
                if request.headers().contains_key(ACTING_FOR_ACTOR_HEADER) {
                    return acting_for::acting_for_invalid();
                }
                next.run(request).await
            },
        ))
        .method_not_allowed_fallback(probe_method_not_allowed)
        .with_state(service)
}

async fn probe_method_not_allowed() -> Response {
    unknown_route()
}

/// axum's `get` also answers HEAD by running the whole read under the
/// route's GET identity and discarding the body. No governed operation
/// publishes HEAD, so a HEAD takes the concealed path of any other method a
/// route does not accept.
async fn refuse_head(
    State(service): State<Arc<HttpService>>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if request.method() == axum::http::Method::HEAD {
        return axum::handler::Handler::call(not_found, request, service).await;
    }
    next.run(request).await
}

/// Construct the production network router. Bearer admission and complete
/// configured OIDC verification wrap every registry route, discovery surfaces
/// and the unknown-route fallback included, so a missing or invalid credential
/// is refused before any route runs. Only the operational probes and the
/// review-completion receiver, which carries its own credential, sit outside.
pub fn authenticated_router(
    service: Arc<HttpService>,
    authenticator: Arc<RegistryAuthenticator>,
) -> Router {
    authenticated_router_with_listener(service, authenticator, false)
}

pub(crate) fn authenticated_router_with_listener(
    service: Arc<HttpService>,
    authenticator: Arc<RegistryAuthenticator>,
    loopback: bool,
) -> Router {
    let posture = service.posture.posture();
    let completion_receiver = service.review_completions.is_some();
    let authenticated = route_set(Arc::clone(&service))
        .layer(middleware::from_fn_with_state(
            authenticator,
            authenticate_request,
        ))
        // Check shape before the bearer, including on the unknown-route fallback.
        .layer(middleware::from_fn(acting_for::enforce_acting_for_header))
        .merge(probe_routes(Arc::clone(&service)));
    let app = if completion_receiver {
        authenticated.merge(
            Router::new()
                .route("/v1/review-completions", post(review_completion))
                .route_layer(middleware::from_fn(acting_for::refuse_not_applicable_layer))
                .with_state(service),
        )
    } else {
        authenticated
    };
    let headers = security_headers(CspBuilder::restrictive(), posture);
    let headers = if loopback && posture == registry_platform_config::Posture::Development {
        headers.without_hsts()
    } else {
        headers
    };
    app.layer(middleware::from_fn(metadata::no_store))
        .layer(middleware::from_fn(crate::correlation::observe))
        .layer(name_failed_check(posture))
        .layer(headers)
}

/// The development-only `failedCheck` member of a refusal body. It sits
/// outside the layer that renders the problem body and records the refusal,
/// so it reads the final body. Under production it leaves every response as
/// it is.
fn name_failed_check(
    posture: registry_platform_config::Posture,
) -> registry_platform_httpsec::refusal_detail::NameFailedCheckLayer {
    registry_platform_httpsec::refusal_detail::name_failed_check(posture)
}

async fn review_completion(
    State(service): State<Arc<HttpService>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(receiver) = service.review_completions.as_ref() else {
        return concealed(FailedCheck::Visibility);
    };
    let Some(recipient) = single_header(&headers, REVIEW_COMPLETION_RECIPIENT_HEADER)
        .filter(|recipient| receiver.contains_recipient(recipient))
    else {
        return review_completion_refused(FailedCheck::DeliverySignature);
    };
    let (Some(id), Some(timestamp), Some(signature)) = (
        single_header(&headers, "webhook-id"),
        single_header(&headers, "webhook-timestamp"),
        single_header(&headers, "webhook-signature"),
    ) else {
        return review_completion_refused(FailedCheck::DeliverySignature);
    };
    let Ok(body) = to_bytes(body, MAX_REVIEW_COMPLETION_BODY_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let content = registry_platform_crypto::delivery_signature::SignedContent {
        id,
        timestamp,
        signature,
        body: &body,
    };
    let (authority, recovery_days) =
        match receiver.verify_completion(recipient, content, std::time::SystemTime::now()) {
            Ok(authority) => authority,
            Err(check) => return review_completion_refused(check),
        };
    if !single_content_type(&headers, "application/json") {
        return unsupported_media_type();
    }
    let completion = match parse_review_completion_body(&body) {
        Ok(completion) => completion,
        Err(location) => return body_refusal(location),
    };
    if let Err(location) =
        validate_review_completion(id, &completion, chrono::Utc::now(), recovery_days)
    {
        return body_refusal(location);
    }
    match receiver.receive(authority, &completion).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(MutationError::InvalidRequest | MutationError::PreconditionFailed) => invalid_request(),
        Err(_) => unavailable(),
    }
}

/// Parse a review completion body against the protocol `ReviewCompletion` type,
/// naming one closed fixed member when that member is missing or malformed.
/// Invalid or duplicate-key JSON, non-object roots, and unknown top-level
/// members stay unlocated.
fn parse_review_completion_body(
    body: &[u8],
) -> Result<registry_review_client::ReviewCompletion, Option<RequestLocation>> {
    let value = parse_json_strict(body).map_err(|_| None)?;
    let object = value.as_object().ok_or(None)?;
    serde_path_to_error::deserialize(&value)
        .map_err(|error| review_completion_deserialize_location(object, &error))
}

fn review_completion_deserialize_location(
    object: &Map<String, Value>,
    error: &serde_path_to_error::Error<serde_json::Error>,
) -> Option<RequestLocation> {
    if object
        .keys()
        .any(|key| ReviewCompletionMember::from_wire_name(key).is_none())
    {
        return None;
    }
    match error.path().iter().next() {
        Some(serde_path_to_error::Segment::Map { key }) => {
            ReviewCompletionMember::from_wire_name(key).map(RequestLocation::review_completion)
        }
        Some(_) => None,
        None => ReviewCompletionMember::ALL
            .into_iter()
            .find(|member| !object.contains_key(member.name()))
            .map(RequestLocation::review_completion),
    }
}

/// Validate post-deserialization review completion invariants, naming one
/// closed fixed member for nil UUIDs or an out-of-window `completedAt` while
/// leaving the `webhook-id` / `eventId` mismatch unlocated.
fn validate_review_completion(
    webhook_id: &str,
    completion: &registry_review_client::ReviewCompletion,
    now: chrono::DateTime<chrono::Utc>,
    recovery_days: u32,
) -> Result<(), Option<RequestLocation>> {
    if webhook_id != completion.event_id.to_string() {
        return Err(None);
    }
    if completion.event_id.is_nil() {
        return Err(Some(RequestLocation::review_completion(
            ReviewCompletionMember::EventId,
        )));
    }
    if completion.request_id.is_nil() {
        return Err(Some(RequestLocation::review_completion(
            ReviewCompletionMember::RequestId,
        )));
    }
    if completion.result_id.is_nil() {
        return Err(Some(RequestLocation::review_completion(
            ReviewCompletionMember::ResultId,
        )));
    }
    if !completion_timestamp_is_acceptable(completion.completed_at, now, recovery_days) {
        return Err(Some(RequestLocation::review_completion(
            ReviewCompletionMember::CompletedAt,
        )));
    }
    Ok(())
}

fn completion_timestamp_is_acceptable(
    completed_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    recovery_days: u32,
) -> bool {
    completed_at >= now - chrono::Duration::days(i64::from(recovery_days))
        && completed_at <= now + chrono::Duration::minutes(5)
}

#[cfg(test)]
mod review_completion_tests {
    use super::{
        completion_timestamp_is_acceptable, parse_review_completion_body,
        validate_review_completion,
    };
    use crate::problem_location::{RequestLocation, ReviewCompletionMember};
    use serde_json::{json, Value};
    use uuid::Uuid;

    const EVENT_ID: &str = "00000000-0000-4000-8000-000000000001";
    const REQUEST_ID: &str = "00000000-0000-4000-8000-000000000002";
    const RESULT_ID: &str = "00000000-0000-4000-8000-000000000003";

    fn valid_body(now: chrono::DateTime<chrono::Utc>) -> Value {
        json!({
            "type": "review.completed",
            "eventId": EVENT_ID,
            "requestId": REQUEST_ID,
            "resultId": RESULT_ID,
            "completedAt": now,
        })
    }

    #[test]
    fn completion_age_uses_the_configured_authority_recovery_window() {
        let now = chrono::Utc::now();
        let retained = now - chrono::Duration::days(120);
        assert!(completion_timestamp_is_acceptable(retained, now, 365));
        assert!(!completion_timestamp_is_acceptable(retained, now, 90));
        assert!(!completion_timestamp_is_acceptable(
            now + chrono::Duration::minutes(6),
            now,
            365,
        ));
    }

    #[test]
    fn parse_review_completion_body_locates_fixed_members_and_leaves_roots_unlocated() {
        let now = chrono::Utc::now();
        let valid_bytes = serde_json::to_vec(&valid_body(now)).expect("valid body serializes");
        let parsed = parse_review_completion_body(&valid_bytes).expect("valid body parses");
        assert_eq!(parsed.event_id.to_string(), EVENT_ID);

        for (member, bad_value) in [
            (ReviewCompletionMember::Type, json!("review.unknown")),
            (ReviewCompletionMember::EventId, json!("not-a-uuid")),
            (ReviewCompletionMember::RequestId, json!(false)),
            (
                ReviewCompletionMember::ResultId,
                json!({"nested": "invalid"}),
            ),
            (ReviewCompletionMember::CompletedAt, json!(1_700_000_000)),
        ] {
            let expected = Some(RequestLocation::review_completion(member));
            let mut missing = valid_body(now);
            missing
                .as_object_mut()
                .expect("object")
                .remove(member.name());
            assert_eq!(
                parse_review_completion_body(&serde_json::to_vec(&missing).unwrap()),
                Err(expected.clone()),
                "missing {}",
                member.name()
            );

            let mut malformed = valid_body(now);
            malformed
                .as_object_mut()
                .expect("object")
                .insert(member.name().to_owned(), bad_value);
            assert_eq!(
                parse_review_completion_body(&serde_json::to_vec(&malformed).unwrap()),
                Err(expected),
                "malformed {}",
                member.name()
            );
        }

        let mut extra = valid_body(now);
        extra
            .as_object_mut()
            .expect("object")
            .insert("unknownExtra".to_owned(), json!("value"));
        let mut extra_with_bad_type = extra.clone();
        extra_with_bad_type
            .as_object_mut()
            .expect("object")
            .insert("type".to_owned(), json!(42));
        let duplicate = format!(
            r#"{{"type":"review.completed","type":"review.completed","eventId":"{EVENT_ID}","requestId":"{REQUEST_ID}","resultId":"{RESULT_ID}","completedAt":"{}"}}"#,
            now.to_rfc3339()
        );
        for (label, raw) in [
            ("empty", Vec::new()),
            ("malformed json", br#"{"type":"review.completed""#.to_vec()),
            ("array root", br#"[]"#.to_vec()),
            ("scalar root", br#""scalar""#.to_vec()),
            ("unknown extra", serde_json::to_vec(&extra).unwrap()),
            (
                "unknown extra with bad known member",
                serde_json::to_vec(&extra_with_bad_type).unwrap(),
            ),
            ("duplicate key", duplicate.into_bytes()),
        ] {
            assert_eq!(parse_review_completion_body(&raw), Err(None), "{label}");
        }
    }

    #[test]
    fn validate_review_completion_locates_nil_uuids_and_timestamp_window_only() {
        let now = chrono::Utc::now();
        let valid_bytes = serde_json::to_vec(&valid_body(now)).expect("valid body serializes");
        let completion = parse_review_completion_body(&valid_bytes).expect("valid body parses");
        assert_eq!(
            validate_review_completion(EVENT_ID, &completion, now, 7),
            Ok(())
        );
        assert_eq!(
            validate_review_completion("00000000-0000-4000-8000-000000000099", &completion, now, 7),
            Err(None)
        );

        let mut nil_event = completion.clone();
        nil_event.event_id = Uuid::nil();
        assert_eq!(
            validate_review_completion(&Uuid::nil().to_string(), &nil_event, now, 7),
            Err(Some(RequestLocation::review_completion(
                ReviewCompletionMember::EventId
            )))
        );

        let mut nil_request = completion.clone();
        nil_request.request_id = Uuid::nil();
        assert_eq!(
            validate_review_completion(EVENT_ID, &nil_request, now, 7),
            Err(Some(RequestLocation::review_completion(
                ReviewCompletionMember::RequestId
            )))
        );

        let mut nil_result = completion.clone();
        nil_result.result_id = Uuid::nil();
        assert_eq!(
            validate_review_completion(EVENT_ID, &nil_result, now, 7),
            Err(Some(RequestLocation::review_completion(
                ReviewCompletionMember::ResultId
            )))
        );

        let mut stale = completion.clone();
        stale.completed_at = now - chrono::Duration::days(8);
        assert_eq!(
            validate_review_completion(EVENT_ID, &stale, now, 7),
            Err(Some(RequestLocation::review_completion(
                ReviewCompletionMember::CompletedAt
            )))
        );

        let mut future = completion;
        future.completed_at = now + chrono::Duration::minutes(10);
        assert_eq!(
            validate_review_completion(EVENT_ID, &future, now, 7),
            Err(Some(RequestLocation::review_completion(
                ReviewCompletionMember::CompletedAt
            )))
        );
    }
}

fn review_completion_refused(check: FailedCheck) -> Response {
    let mut response = refusal_problem(ProblemCode::AuthenticationRefused, check);
    response.headers_mut().insert(
        axum::http::header::WWW_AUTHENTICATE,
        axum::http::HeaderValue::from_static(
            r#"Registry-Signature scheme="standard-webhooks", version="v1""#,
        ),
    );
    response
}

async fn health() -> Response {
    Json(json!({"status": "alive"})).into_response()
}

async fn ready(State(service): State<Arc<HttpService>>) -> Response {
    if service.readiness.is_ready().await {
        let mut members = service.posture.ready_member();
        members.insert("status".to_owned(), json!("ready"));
        Json(members).into_response()
    } else {
        fixed_problem(ProblemCode::RuntimeNotReady)
    }
}

async fn openapi(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return concealed(FailedCheck::Visibility);
    };
    let visible = visible_openapi_surfaces(&service, &claims, &options);
    let visible_actions = actions::visible_actions(&service, &claims, &options);
    let imports = ingestion::import_surfaces(&service, &claims, &options);
    let visible_statistics = statistics::metadata(&service, &claims, &options);
    let visible_proposals = visible_proposal_operations(&service, &claims, &options, |_| true);
    let mandate_checks_visible = mandate_checks::visible(&service.registry, &claims, &options);
    if visible.is_empty()
        && visible_actions.is_empty()
        && imports.is_empty()
        && visible_statistics.is_empty()
        && visible_proposals.is_empty()
        && !mandate_checks_visible
    {
        return concealed(FailedCheck::Visibility);
    }

    let mut paths = Map::new();
    let mut readable_by_entity: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut writable_by_input_schema: BTreeMap<String, (String, BTreeSet<String>)> =
        BTreeMap::new();
    let mut has_access_log = false;
    for surface in &visible {
        let path = paths
            .entry(surface.route.path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(methods) = path else {
            unreachable!("OpenAPI paths are objects")
        };
        let request_schema_ref =
            openapi_input_schema_id(&surface.entity.id, surface.route.operation);
        let access_profiles = OpenApiAccessProfiles::for_caller(
            surface.context.selected_profile(),
            &surface.admitted_profiles,
        );
        let readable_fields = matches!(access_profiles, OpenApiAccessProfiles::Selected(_))
            .then_some(&surface.readable_fields);
        // The same check a revision read runs decides whether this caller's
        // document declares the Proposal link.
        let proposal_links = surface.route.revision_kind.is_some()
            && surface.admitted_profiles.iter().any(|profile| {
                proposal_link_access(&service, &claims, profile, surface.context.acting_for())
                    .is_some()
            });
        let spec = OpenApiOperationSpec {
            registry_identifier: service.registry.registry_id(),
            route: surface.route,
            entity: surface.entity,
            entities: service.registry.entities(),
            response_entity: surface.response_entity,
            query: service.registry.queries(),
            schema_ref: &surface.response_entity.id,
            request_schema_ref: &request_schema_ref,
            readable_fields,
            access_profiles,
            proposal_links,
            inline_actions: caller_may_observe_actions(&service, &claims, surface),
        };
        methods.insert(
            method_name(surface.route.method).to_owned(),
            openapi_operation(spec),
        );
        crate::artifacts::append_batch_get_openapi(&mut paths, spec);
        if surface.route.operation == Operation::Get
            && surface.read_path.is_none()
            && surface.entity.access_log.is_some()
        {
            let access_log = paths
                .entry(access_log_path(surface.route))
                .or_insert_with(|| Value::Object(Map::new()));
            access_log
                .as_object_mut()
                .expect("OpenAPI paths are objects")
                .insert(
                    "get".to_owned(),
                    openapi_access_log_operation(
                        surface.route,
                        surface.entity,
                        service.registry.entities(),
                        access_profiles,
                    ),
                );
            has_access_log = true;
        }
        if surface.route.operation == Operation::Get && surface.read_path.is_none() {
            for slot in surface.entity.attachments.values() {
                let slot_profiles = surface
                    .admitted_profiles
                    .iter()
                    .filter(|profile_id| {
                        surface
                            .entity
                            .access_profiles
                            .get(profile_id.as_str())
                            .is_some_and(|profile| profile.readable_attachments.contains(&slot.id))
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                let Some(first) = slot_profiles.first() else {
                    continue;
                };
                let slot_access_profiles = OpenApiAccessProfiles::for_caller(first, &slot_profiles);
                paths
                    .entry(record_attachment_path(surface.route, &slot.id))
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .expect("OpenAPI paths are objects")
                    .insert(
                        "get".to_owned(),
                        openapi_record_attachment_operation(
                            surface.route,
                            surface.entity,
                            service.registry.entities(),
                            slot,
                            slot_access_profiles,
                        ),
                    );
            }
        }
        let surface_readable = admitted_readable_fields(surface);
        readable_by_entity
            .entry(surface.response_entity.id.clone())
            .and_modify(|fields| {
                fields.extend(surface_readable.iter().cloned());
            })
            .or_insert(surface_readable);
        if matches!(
            surface.route.operation,
            Operation::Create | Operation::Batch
        ) {
            let entry = writable_by_input_schema
                .entry(request_schema_ref)
                .or_insert_with(|| (surface.entity.id.clone(), BTreeSet::new()));
            for profile_id in &surface.admitted_profiles {
                if let Some(profile) = surface.entity.access_profiles.get(profile_id) {
                    entry.1.extend(profile.writable_fields.iter().cloned());
                }
            }
        }
    }

    let mut schemas = readable_by_entity
        .iter()
        .filter_map(|(entity_id, readable)| {
            filtered_schema(&service, entity_id, readable).map(|schema| (entity_id.clone(), schema))
        })
        .collect::<Map<String, Value>>();
    let has_record_schemas = !schemas.is_empty();
    let has_registry_metadata = !visible_metadata_entries_from_surfaces(&service, &visible)
        .is_empty()
        || !visible_actions.is_empty()
        || !visible_statistics.is_empty()
        || !visible_proposals.is_empty();
    schemas.extend(writable_by_input_schema.iter().filter_map(
        |(schema_id, (entity_id, writable))| {
            service.registry.entities().get(entity_id).map(|entity| {
                (
                    schema_id.clone(),
                    openapi_entity_input_schema(entity, Some(writable)),
                )
            })
        },
    ));
    if has_access_log {
        schemas.insert(
            ACCESS_LOG_RESPONSE_SCHEMA_ID.to_owned(),
            openapi_access_log_response_schema(),
        );
    }
    actions::append_openapi(
        &visible_actions,
        service.registry.entities(),
        &mut paths,
        &mut schemas,
    );
    if crate::artifacts::append_proposal_openapi(
        &mut paths,
        service.registry.actions(),
        service.registry.entities(),
        Some(&visible_proposals),
    )
    .is_err()
    {
        return unavailable();
    }
    if claims.principal().is_some() {
        proposals::describe_receipts(&mut paths);
    }
    statistics::append_openapi(&service, &claims, &options, &mut paths, &mut schemas);
    if service.external_views.is_some() {
        crate::external_view_artifacts::append(
            &mut paths,
            service.registry.external_views(),
            |profile, entity, purpose, operation| {
                visible.iter().any(|surface| {
                    surface.route.entity_id == entity
                        && surface.route.operation == operation
                        && surface.read_path.is_none()
                        && surface
                            .admitted_profiles
                            .iter()
                            .any(|admitted| admitted == profile)
                        && surface.context.purpose() == Some(purpose)
                })
            },
        );
    }
    crate::artifacts::append_probe_openapi(&mut paths, &mut schemas);
    crate::artifacts::append_discovery_openapi(
        &mut paths,
        &mut schemas,
        has_record_schemas,
        has_registry_metadata,
    );
    if has_registry_metadata {
        paths["/v1/registry"]["get"]["responses"]["200"]["headers"]["Registry-Action-Settlement"] = json!({
            "description":"Immediate Actions with receipt lookup support settleReceipt under the original key.",
            "schema":{"type":"string","const":"by-key-v1"}
        });
    }
    crate::artifacts::append_gis_metadata_openapi(&mut paths, &mut schemas);
    let visible_gis = gis::visible_gis_openapi_targets(
        &service,
        &claims,
        options.access_profile().map(String::as_str),
    );
    crate::artifacts::append_gis_collection_openapi(&mut paths, &mut schemas, &visible_gis);
    if service.review_completions.is_some() {
        crate::artifacts::append_review_completion_openapi(&mut paths, &mut schemas);
    }
    if mandate_checks_visible {
        crate::artifacts::append_mandate_check_openapi(&mut paths);
    }
    if service
        .registry
        .entities()
        .values()
        .any(|entity| entity.membership.is_some())
        && claims.actor_subject().is_none()
    {
        crate::artifacts::append_acting_for_parties_openapi(&mut paths, &mut schemas);
    }
    if service.mutations.is_some() {
        let ordinary_batch =
            visible_surfaces(&service, &claims, &options, authorize_profile_claims)
                .into_iter()
                .filter(|surface| surface.route.operation == Operation::Batch)
                .collect::<Vec<_>>();
        ingestion::append_openapi(&ordinary_batch, &mut paths, &mut schemas);
        ingestion::append_openapi(&imports, &mut paths, &mut schemas);
    }
    Json(json!({
        "openapi": "3.1.0",
        "info": {"title": service.registry.registry_id(), "version": service.registry.version()},
        "servers": [{"url": public_deployment_base_path(&service)}],
        "paths": paths,
        "components": openapi_components(schemas, !visible_actions.is_empty() || !visible_proposals.is_empty())
    }))
    .into_response()
}

async fn registry_metadata(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return concealed(FailedCheck::Visibility);
    };
    // The named service can discover its operations before it has a
    // statement. Only the data route binds the statement to a request.
    let surfaces = visible_surfaces(&service, &claims, &options, check_record_profile_claims);
    let operations = metadata::operations(&service, &surfaces);
    let visible = visible_metadata_entries_from_surfaces(&service, &surfaces);
    let Ok(mut action_metadata) = actions::metadata(&service, &claims, &options).await else {
        tracing::error!("the earlier register revisions of the Actions could not be read");
        return fixed_problem(ProblemCode::ServiceUnavailable);
    };
    let visible_statistics = statistics::metadata(&service, &claims, &options);
    let visible_proposals = visible_proposal_operations(&service, &claims, &options, |_| true);
    if visible.is_empty()
        && action_metadata.is_empty()
        && visible_statistics.is_empty()
        && visible_proposals.is_empty()
    {
        return concealed(FailedCheck::Visibility);
    }

    let mut entities: BTreeMap<String, MetadataEntity> = BTreeMap::new();
    let mut readable_by_entity: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, entry, _) in &visible {
        readable_by_entity
            .entry(entry.response_entity_id.clone())
            .or_default()
            .extend(entry.readable_fields.iter().cloned());
    }
    for (_, entry, admitted_profiles) in visible {
        let Some(response_entity) = service.registry.entities().get(&entry.response_entity_id)
        else {
            return concealed(FailedCheck::Visibility);
        };
        let Some(dataset_identifier) = response_entity.primary_dataset.as_ref() else {
            return concealed(FailedCheck::Visibility);
        };
        let profile_set: BTreeSet<String> = admitted_profiles.iter().cloned().collect();
        entities
            .entry(response_entity.id.clone())
            .and_modify(|metadata| {
                metadata
                    .operations
                    .entry(entry.operation)
                    .and_modify(|(selected, all)| {
                        *selected = entry.access_profile.clone();
                        all.extend(profile_set.iter().cloned());
                    })
                    .or_insert_with(|| (entry.access_profile.clone(), profile_set.clone()));
                metadata
                    .readable_fields
                    .extend(entry.readable_fields.iter().cloned());
            })
            .or_insert_with(|| MetadataEntity {
                id: response_entity.id.clone(),
                dataset_identifier: dataset_identifier.clone(),
                route: response_entity.route.clone(),
                operations: BTreeMap::from([(
                    entry.operation,
                    (entry.access_profile.clone(), profile_set),
                )]),
                readable_fields: entry.readable_fields.clone(),
                schema_path: format!("/v1/schemas/{}", response_entity.id),
                mutation_policy: response_entity.change_control.as_ref().map(|control| {
                    Value::Object(
                        control
                            .required_for
                            .iter()
                            .map(|operation| {
                                (
                                    operation_name(*operation).to_owned(),
                                    json!("proposal-required"),
                                )
                            })
                            .collect(),
                    )
                }),
            });
    }
    let visible_types: BTreeSet<String> = entities.keys().cloned().collect();
    let entities = entities
        .into_values()
        .map(|entity| {
            let mut metadata = json!({
                "id": entity.id,
                "datasetIdentifier": entity.dataset_identifier,
                "route": entity.route,
                "operations": entity.operations.into_iter().map(|(operation, (access_profile, access_profiles))| json!({
                    "operation": operation_name(operation),
                    "accessProfile": access_profile,
                    "accessProfiles": access_profiles,
                })).collect::<Vec<_>>(),
                "readableFields": entity.readable_fields,
                "schema": entity.schema_path,
            });
            if let Some(mutation_policy) = entity.mutation_policy {
                metadata["mutationPolicy"] = mutation_policy;
            }
            if let Some(record_type) = service.registry.entities().get(&entity.id) {
                metadata["apiName"] = json!(record_type.api_name);
                metadata["revision"] = json!(record_type.definition_revision);
                let mut display = json!(record_type.display);
                if record_type.display.title_field.as_ref()
                    .is_some_and(|field| !entity.readable_fields.contains(field)) {
                    display.as_object_mut().expect("display is an object").remove("titleField");
                }
                metadata["display"] = display;
                if let Some(event_record) = &record_type.event_record {
                    metadata["eventRecord"] = metadata::event_record_metadata(
                        event_record,
                        &entity.readable_fields,
                        &visible_types,
                    );
                }
            }
            metadata
        })
        .collect::<Vec<_>>();
    let mut metadata = json!({
        "id": service.registry.registry_id(),
        "version": service.registry.version(),
        "revision": service.registry.revision(),
        "recordTypes": entities,
        "metadataVersion": "2",
        "operations": operations,
    });
    if !visible_statistics.is_empty() {
        metadata["statisticalDatasets"] = json!(visible_statistics);
    }
    // A reader sees the effects on the Record types this document shows it.
    let visible_record_types = metadata["recordTypes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|record_type| record_type["id"].as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    // A lifecycle reader can describe the inputs it may inspect without
    // acquiring authority to start another Proposal.
    for (action_id, profile_id, operation) in &visible_proposals {
        if *operation != crate::model::ProposalOperation::Get
            || action_metadata
                .iter()
                .any(|entry| entry["id"].as_str() == Some(action_id.as_str()))
        {
            continue;
        }
        let Some(action) = service
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| &action.id == action_id)
        else {
            continue;
        };
        let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        let Some(grant) = proposal.permissions.iter().find(|grant| {
            &grant.profile_id == profile_id
                && grant
                    .operations
                    .contains(&crate::model::ProposalOperation::Get)
        }) else {
            continue;
        };
        let mut description = crate::artifacts::public_action_metadata_entry(
            action,
            service.registry.entities(),
            Some(profile_id),
        );
        description["routes"] = json!({});
        description
            .as_object_mut()
            .expect("Action description")
            .remove("route");
        description
            .as_object_mut()
            .expect("Action description")
            .remove("conditionRoute");
        description["requiredConditionKeys"] = json!([]);
        description["writableInputs"] = json!([]);
        // The effects a Proposal applies, limited to Record types this
        // document already shows the reader; no Action grant is involved.
        description["resultEffects"] = json!(action
            .effects
            .iter()
            .filter(|effect| visible_record_types.contains(&effect.target.entity_id))
            .map(|effect| json!({
                "effect": effect.id,
                "recordType": effect.target.entity_id,
                "operation": crate::artifacts::operation_name(effect.operation),
            }))
            .collect::<Vec<_>>());
        if let Some(attachments) = description["attachments"].as_array_mut() {
            attachments.retain(|slot| {
                slot["id"]
                    .as_str()
                    .is_some_and(|id| grant.readable_attachments.contains(id))
            });
        }
        if let Some(inputs) = description["inputs"].as_array_mut() {
            inputs.retain(|input| {
                input["id"]
                    .as_str()
                    .is_some_and(|id| grant.readable_inputs.contains(id))
            });
        }
        if let Some(inputs) = description["referenceInputs"].as_array_mut() {
            inputs.retain(|input| {
                input["input"]
                    .as_str()
                    .is_some_and(|id| grant.readable_inputs.contains(id))
            });
        }
        // The submission schema names every input and attachment slot, so it
        // is served only to a reader that can read all of them.
        if !action
            .inputs
            .iter()
            .all(|input| grant.readable_inputs.contains(&input.id))
            || !proposal
                .attachments
                .keys()
                .all(|slot| grant.readable_attachments.contains(slot))
        {
            description
                .as_object_mut()
                .expect("Action description")
                .remove("submissionSchema");
        }
        // The subject input is named only to a reader that can read it.
        if !description["subject"]["input"]
            .as_str()
            .is_some_and(|id| grant.readable_inputs.contains(id))
        {
            description
                .as_object_mut()
                .expect("Action description")
                .remove("subject");
        }
        action_metadata.push(description);
    }
    if !action_metadata.is_empty() {
        metadata["actions"] = Value::Array(action_metadata);
    }
    if !visible_proposals.is_empty() {
        let list_profiles = visible_proposals
            .iter()
            .filter(|(_, _, operation)| *operation == crate::model::ProposalOperation::List)
            .map(|(_, profile, _)| profile)
            .collect::<BTreeSet<_>>();
        let get_profiles = visible_proposals
            .iter()
            .filter(|(_, _, operation)| *operation == crate::model::ProposalOperation::Get)
            .map(|(_, profile, _)| profile)
            .collect::<BTreeSet<_>>();
        // One entry for each visible grant: a profile with an owner and a
        // subject entry for one Action has two.
        let mut inventory = Vec::new();
        let mut described = BTreeSet::new();
        for (action_id, profile, _) in &visible_proposals {
            if !described.insert((action_id, profile)) {
                continue;
            }
            let Some(action) = service
                .registry
                .actions()
                .actions
                .iter()
                .find(|candidate| &candidate.id == action_id)
            else {
                continue;
            };
            let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution
            else {
                continue;
            };
            for grant in proposal
                .permissions
                .iter()
                .filter(|grant| &grant.profile_id == profile)
            {
                let operations = grant
                    .operations
                    .iter()
                    .filter(|operation| {
                        visible_proposals.contains(&(
                            action_id.clone(),
                            profile.clone(),
                            **operation,
                        ))
                    })
                    .map(|operation| operation.as_str())
                    .collect::<Vec<_>>();
                if operations.is_empty() {
                    continue;
                }
                let mut entry = json!({
                    "actionId": action_id, "accessProfile": profile, "operations": operations,
                    "readableInputs": if operations.contains(&"get") { grant.readable_inputs.clone() } else { BTreeSet::new() },
                    "writableInputs": crate::artifacts::proposal_writable_inputs(action, grant),
                    "readableContextFields": if operations.contains(&"get-review-context") || operations.contains(&"get-task-grant-context") { grant.readable_context_fields.clone() } else { BTreeSet::new() },
                });
                if let Some(party) = grant.party {
                    entry["party"] = json!(party);
                }
                if operations.contains(&"get") {
                    if let Some(digest) =
                        crate::artifacts::owner_binding_digest(&service.registry, action, grant)
                    {
                        entry["ownerBindingDigest"] = json!(digest);
                    }
                }
                inventory.push(entry);
            }
        }
        metadata["proposals"] = json!({"method":"GET","path":"/v1/proposals", "accessProfiles":list_profiles,
            "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":get_profiles},
            "actions":inventory});
    }
    // A peer that runs in lock-step with this engine release, such as a
    // Casework source adapter, compares this header with its own release and
    // names a mismatch instead of reporting an undecodable contract.
    let mut response = (
        [
            (
                axum::http::HeaderName::from_static("registry-engine-version"),
                registry_platform_buildinfo::DISPLAY_VERSION,
            ),
            (
                axum::http::HeaderName::from_static("registry-action-settlement"),
                "by-key-v1",
            ),
        ],
        Json(metadata),
    )
        .into_response();
    use crate::model::ProposalOperation as Op;
    if claims.principal().is_some() {
        if visible_proposals.iter().any(|(_, _, op)| *op == Op::Get) {
            response.headers_mut().insert(
                "registry-proposal-status",
                HeaderValue::from_static("submission-v1"),
            );
        }
        if visible_proposals.iter().any(|(_, _, op)| {
            matches!(
                op,
                Op::Answer
                    | Op::Edit
                    | Op::Add
                    | Op::Submit
                    | Op::Revise
                    | Op::Cancel
                    | Op::Apply
                    | Op::Rebase
                    | Op::Retry
                    | Op::Message
            )
        }) || actions::visible_actions(&service, &claims, &options)
            .iter()
            .any(|surface| {
                surface.route.kind == crate::model::ActionRouteKind::Invoke
                    && surface.action.execution.is_proposal()
            })
        {
            response.headers_mut().insert(
                "registry-proposal-settlement",
                HeaderValue::from_static("by-key-v1"),
            );
        }
    }
    response
}

async fn record_schema(
    State(service): State<Arc<HttpService>>,
    Path(record_type_id): Path<String>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return concealed(FailedCheck::Visibility);
    };
    let surfaces = visible_surfaces(&service, &claims, &options, authorize_profile_claims)
        .into_iter()
        .filter(|surface| surface.response_entity.id == record_type_id)
        .collect::<Vec<_>>();
    let Some(first) = surfaces.first() else {
        return concealed(FailedCheck::Visibility);
    };
    let readable =
        surfaces
            .iter()
            .skip(1)
            .fold(first.readable_fields.clone(), |mut fields, surface| {
                fields.extend(surface.readable_fields.iter().cloned());
                fields
            });
    match filtered_schema(&service, &record_type_id, &readable) {
        Some(schema) => Json(schema).into_response(),
        None => concealed(FailedCheck::Visibility),
    }
}

async fn admit_record_read<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    headers: &HeaderMap,
    target_record: Option<&String>,
    correlation: &RequestCorrelation,
) -> Result<AuthorizedSurface<'a>, Response> {
    let refusal = match select_record_route(service, route, claims, options, headers) {
        Ok(surface) => return Ok(surface),
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return Err(crate::correlation::ambiguous_access_profile_response(
                profiles,
            ));
        }
        Err(RouteAdmissionError::Refused(refusal)) => refusal,
    };
    if let Some(problem) =
        refusal.missing_statement_problem(service, route, options, claims, headers, |_| true)
    {
        return Err(
            audited_known_read_refusal(service, route, claims, None, problem, correlation).await,
        );
    }
    Err(audited_read_concealment(
        service,
        route,
        options,
        claims,
        target_record,
        correlation,
        refusal,
    )
    .await)
}

fn is_membership_source(service: &HttpService, route: &CompiledRoute) -> bool {
    service
        .registry
        .entities()
        .get(&route.entity_id)
        .is_some_and(|entity| entity.membership.is_some())
}

// A membership list or snapshot refuses a statement even when the selected
// grant cannot be used in the caller's own right. List also covers relationship
// paths rooted at a membership Record.
async fn refuse_membership_listing_statement(
    service: &HttpService,
    route: &CompiledRoute,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    correlation: &RequestCorrelation,
) -> Option<Response> {
    if !headers.contains_key(ACTING_FOR_ACTOR_HEADER)
        || !matches!(route.operation, Operation::List | Operation::Snapshot)
        || !is_membership_source(service, route)
    {
        return None;
    }
    Some(
        audited_known_read_refusal(
            service,
            route,
            claims,
            None,
            fixed_problem(ProblemCode::RequestActingForStatementNotAccepted),
            correlation,
        )
        .await,
    )
}

async fn read_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    Path(path): Path<HashMap<String, String>>,
) -> Response {
    if let Some(response) =
        refuse_membership_listing_statement(&service, &route, &claims, &headers, &correlation).await
    {
        return response;
    }
    let retired_paging = has_retired_page_parameter(raw_query.as_deref());
    let parsed = if retired_paging {
        QueryOptions::for_admission(raw_query.as_deref())
    } else {
        QueryOptions::parse(raw_query.as_deref(), true)
    };
    let options = match parsed {
        Ok(options) => options,
        Err(_) if retired_paging => {
            return audited_read_concealment(
                &service,
                &route,
                &QueryOptions::default(),
                &claims,
                path.get("record_id"),
                &correlation,
                RouteRefusal::admission_check(FailedCheck::AccessProfile),
            )
            .await;
        }
        Err(error) => {
            return audited_known_read_refusal(
                &service,
                &route,
                &claims,
                path.get("record_id"),
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match admit_record_read(
        &service,
        &route,
        &claims,
        &options,
        &headers,
        path.get("record_id"),
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        surface.context = surface
            .context
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            path.get("record_id"),
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface
        .context
        .bind_access_attribution(surface.response_entity, &headers)
    {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let representation = negotiated_read_representation(&headers);

    match route.operation {
        Operation::Get => {
            if surface.read_path.is_some() || options.has_non_history_query_members() {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    options
                        .first_non_history_member()
                        .map_or_else(invalid_query, invalid_query_at),
                    &correlation,
                )
                .await;
            }
            if options.included_actions().is_some() {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    invalid_query_at("actions"),
                    &correlation,
                )
                .await;
            }
            let include_actions = options.include_actions();
            if include_actions && representation == CursorRepresentation::GeoJson {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    invalid_query_at("include"),
                    &correlation,
                )
                .await;
            }
            let Some(record_id) = path.get("record_id") else {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    None,
                    concealed(FailedCheck::Visibility),
                    &correlation,
                )
                .await;
            };
            if !valid_canonical_record_uuid(record_id) {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    Some(record_id),
                    concealed(FailedCheck::Visibility),
                    &correlation,
                )
                .await;
            }
            let readable_fields = match resolve_select(
                surface.response_entity,
                &surface.readable_fields,
                options.select_clause(),
            ) {
                Ok(Some(fields)) => fields,
                Ok(None) => surface.readable_fields.clone(),
                Err(()) => {
                    return audited_read_refusal_with_reason(
                        &service,
                        &route,
                        &surface,
                        Some(record_id),
                        profile_not_authorized(FailedCheck::Disclosure),
                        &correlation,
                        Some(ReadRefusalReason::SelectOverreach),
                    )
                    .await;
                }
            };
            if representation == CursorRepresentation::GeoJson && !geojson_available(&surface) {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    Some(record_id),
                    profile_not_authorized(FailedCheck::Disclosure),
                    &correlation,
                )
                .await;
            }
            if retired_paging {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    Some(record_id),
                    invalid_query_at("query"),
                    &correlation,
                )
                .await;
            }
            let selected_profile = surface.context.selected_profile().to_owned();
            let request = RecordReadRequest {
                entity_id: route.entity_id.clone(),
                operation_id: route.id.clone(),
                method: route.method,
                context: surface.context,
                selected_fields: readable_fields,
                representation,
                adapter: CursorAdapter::Native,
                adapter_origin: None,
                geojson_next_link_prefix: None,
                kind: RecordReadKind::Get {
                    id: record_id.clone(),
                },
                maximum_records: 1,
                include_actions: None,
                correlation: correlation.clone(),
            };
            match service.records.get(request).await {
                Ok(Some(record)) if include_actions => {
                    let actions = match actions::availability::observe_for_record_get(
                        &service,
                        surface.response_entity,
                        record_id,
                        &selected_profile,
                        &claims,
                        &headers,
                        &correlation,
                    )
                    .await
                    {
                        Ok(actions) => actions,
                        Err(response) => return response,
                    };
                    let Ok(mut body) = serde_json::from_slice::<Value>(record.body()) else {
                        return unavailable();
                    };
                    let Some(object) = body.as_object_mut() else {
                        return unavailable();
                    };
                    object.insert("actions".to_owned(), Value::Array(actions));
                    let held = match record.content_type() {
                        "application/ld+json" => HeldReadResponse::from_json_ld(&body),
                        _ => HeldReadResponse::from_json(&body),
                    };
                    match held {
                        Ok(held) => exact_read_no_store(
                            held,
                            surface.response_entity,
                            public_deployment_prefix(&service),
                        ),
                        Err(_) => unavailable(),
                    }
                }
                Ok(Some(record)) => exact_read(
                    record,
                    surface.response_entity,
                    public_deployment_prefix(&service),
                ),
                Ok(None) => concealed(FailedCheck::Visibility),
                Err(ReadServiceError::Unavailable | ReadServiceError::SnapshotUnreadable) => {
                    unavailable()
                }
                Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
                Err(ReadServiceError::CursorInvalid) => cursor_invalid(),
                Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
            }
        }
        Operation::List => {
            if surface.read_path.is_some()
                && !path
                    .get("record_id")
                    .is_some_and(|record_id| valid_canonical_record_uuid(record_id))
            {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    concealed(FailedCheck::Visibility),
                    &correlation,
                )
                .await;
            }
            if retired_paging {
                let response = if representation == CursorRepresentation::GeoJson
                    && !geojson_available(&surface)
                {
                    profile_not_authorized(FailedCheck::Disclosure)
                } else {
                    invalid_query_at("query")
                };
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    response,
                    &correlation,
                )
                .await;
            }
            let mut query = match read_query(
                &service,
                &route,
                &surface,
                &options,
                path.get("record_id").map(String::as_str),
                representation,
                CursorAdapter::Native,
            )
            .await
            {
                Ok(Some(query)) => query,
                Ok(None) => return unavailable(),
                Err(
                    error @ (ReadQueryError::Invalid
                    | ReadQueryError::InvalidAt(_)
                    | ReadQueryError::FilterRequired(_)),
                ) => {
                    return audited_read_refusal_with_reason(
                        &service,
                        &route,
                        &surface,
                        path.get("record_id"),
                        error.problem(),
                        &correlation,
                        matches!(error, ReadQueryError::InvalidAt("$select"))
                            .then_some(ReadRefusalReason::SelectOverreach),
                    )
                    .await;
                }
                Err(ReadQueryError::CursorInvalid) => {
                    return audited_read_refusal(
                        &service,
                        &route,
                        &surface,
                        path.get("record_id"),
                        cursor_invalid(),
                        &correlation,
                    )
                    .await;
                }
            };
            let readable_fields = query
                .cursor_binding
                .selected_fields
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>();
            if !readable_fields.is_subset(&surface.readable_fields) {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    profile_not_authorized(FailedCheck::Disclosure),
                    &correlation,
                )
                .await;
            }
            if representation == CursorRepresentation::GeoJson && !geojson_available(&surface) {
                return audited_read_refusal(
                    &service,
                    &route,
                    &surface,
                    path.get("record_id"),
                    profile_not_authorized(FailedCheck::Disclosure),
                    &correlation,
                )
                .await;
            }
            // A continuation carries the Actions of its first page, so every
            // page of one List reports them. The caller's right to each is
            // checked again on every page.
            let include_actions = if options.include_actions() {
                if surface.read_path.is_some() || representation == CursorRepresentation::GeoJson {
                    return audited_read_refusal(
                        &service,
                        &route,
                        &surface,
                        path.get("record_id"),
                        invalid_query_at("include"),
                        &correlation,
                    )
                    .await;
                }
                let Some(requested) = options.included_actions() else {
                    return audited_read_refusal(
                        &service,
                        &route,
                        &surface,
                        path.get("record_id"),
                        invalid_query_at("actions"),
                        &correlation,
                    )
                    .await;
                };
                Some(requested.to_vec())
            } else {
                Some(query.cursor_query.included_actions.clone())
                    .filter(|requested| !requested.is_empty())
            };
            let mut refused_actions = BTreeSet::new();
            if let Some(requested) = &include_actions {
                let selected_profile = surface.context.selected_profile();
                let valid = requested.iter().all(|action_id| {
                    service
                        .registry
                        .actions()
                        .actions
                        .iter()
                        .find(|action| action.id == *action_id)
                        .is_some_and(|action| {
                            actions::availability::action_authorized_for_profile(
                                &service,
                                action,
                                selected_profile,
                                &claims,
                            ) && action_targets_entity(action, &surface.response_entity.id)
                        })
                });
                if !valid {
                    let problem = if options.skiptoken().is_some() {
                        cursor_invalid()
                    } else {
                        invalid_query_at("actions")
                    };
                    return audited_read_refusal(
                        &service,
                        &route,
                        &surface,
                        path.get("record_id"),
                        problem,
                        &correlation,
                    )
                    .await;
                }
                // The party that narrows the List narrows each Action too, as
                // it does beside one Record.
                refused_actions = service
                    .registry
                    .actions()
                    .actions
                    .iter()
                    .filter(|action| {
                        requested.contains(&action.id)
                            && !actions::availability::action_binds_named_party(
                                &service,
                                action,
                                selected_profile,
                                &claims,
                                &headers,
                            )
                    })
                    .map(|action| action.id.clone())
                    .collect();
            }
            query.cursor_query.included_actions = include_actions.clone().unwrap_or_default();
            let maximum_records = usize::from(query.page_size) + 1;
            let kind = if let Some(read_path) = surface.read_path {
                RecordReadKind::Relationship {
                    root_id: path
                        .get("record_id")
                        .expect("relationship root id was validated")
                        .clone(),
                    path_id: read_path.id.clone(),
                    plan: query,
                }
            } else {
                RecordReadKind::List { plan: query }
            };
            let request = RecordReadRequest {
                entity_id: route.entity_id.clone(),
                operation_id: route.id.clone(),
                method: route.method,
                context: surface.context,
                selected_fields: readable_fields,
                representation,
                adapter: CursorAdapter::Native,
                adapter_origin: None,
                geojson_next_link_prefix: None,
                kind,
                maximum_records,
                include_actions,
                correlation: correlation.clone(),
            };
            let listed = service.records.list(request).await.and_then(|response| {
                actions::availability::refuse_listed_actions(response, &refused_actions)
            });
            match listed {
                Ok(response) => exact_read_no_store(
                    response,
                    surface.response_entity,
                    public_deployment_prefix(&service),
                ),
                Err(ReadServiceError::Unavailable | ReadServiceError::SnapshotUnreadable) => {
                    unavailable()
                }
                Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
                Err(ReadServiceError::CursorInvalid) => cursor_invalid(),
                Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
            }
        }
        _ => concealed(FailedCheck::Operation),
    }
}

async fn lookup_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let retired_paging = has_retired_page_parameter(raw_query.as_deref());
    let parsed = if retired_paging {
        QueryOptions::for_admission(raw_query.as_deref())
    } else {
        QueryOptions::parse(raw_query.as_deref(), true)
    };
    let options = match parsed {
        Ok(options) => options,
        Err(_) if retired_paging => {
            return audited_read_concealment(
                &service,
                &route,
                &QueryOptions::default(),
                &claims,
                None,
                &correlation,
                RouteRefusal::admission_check(FailedCheck::AccessProfile),
            )
            .await;
        }
        Err(error) => {
            return audited_known_read_refusal(
                &service,
                &route,
                &claims,
                None,
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match admit_record_read(
        &service,
        &route,
        &claims,
        &options,
        &headers,
        None,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        surface.context = surface
            .context
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface
        .context
        .bind_access_attribution(surface.response_entity, &headers)
    {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    if retired_paging {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            invalid_query_at("query"),
            &correlation,
        )
        .await;
    }
    if surface.read_path.is_some()
        || options.has_non_projection_query_members()
        || options.first_include_member().is_some()
    {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            options
                .first_non_projection_member()
                .or_else(|| options.first_include_member())
                .map_or_else(invalid_query, invalid_query_at),
            &correlation,
        )
        .await;
    }
    let readable_fields = match resolve_select(
        surface.response_entity,
        &surface.readable_fields,
        options.select_clause(),
    ) {
        Ok(Some(fields)) => fields,
        Ok(None) => surface.readable_fields.clone(),
        Err(()) => {
            return audited_read_refusal_with_reason(
                &service,
                &route,
                &surface,
                None,
                profile_not_authorized(FailedCheck::Disclosure),
                &correlation,
                Some(ReadRefusalReason::SelectOverreach),
            )
            .await;
        }
    };
    if !single_content_type(&headers, "application/json") {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    let Ok(body) = bounded_body_to(body, MAX_LOOKUP_BODY_BYTES).await else {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let body = match parse_lookup_body(&body) {
        Ok(body) => body,
        Err(location) => {
            return audited_read_refusal(
                &service,
                &route,
                &surface,
                None,
                body_refusal(location),
                &correlation,
            )
            .await;
        }
    };
    let selector = match resolve_lookup_selector(&service, &route, &surface, &claims, &body) {
        Ok(selector) => selector,
        Err(LookupResolutionError::InvalidValues | LookupResolutionError::ValuesNotAccepted) => {
            return audited_read_refusal(
                &service,
                &route,
                &surface,
                None,
                invalid_request_at(&RequestLocation::lookup_values()),
                &correlation,
            )
            .await;
        }
        Err(LookupResolutionError::Unresolved) => {
            return audited_read_refusal(
                &service,
                &route,
                &surface,
                None,
                lookup_unresolved(),
                &correlation,
            )
            .await;
        }
    };
    if !readable_fields.is_subset(&surface.readable_fields) {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            profile_not_authorized(FailedCheck::Disclosure),
            &correlation,
        )
        .await;
    }
    let Some(operation) =
        lookup_query_operation_for_selector(&service, &route, &surface, &selector.selector_id)
    else {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            lookup_unresolved(),
            &correlation,
        )
        .await;
    };
    if !readable_fields
        .iter()
        .all(|field| operation.projection_fields.contains(field))
    {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            profile_not_authorized(FailedCheck::Disclosure),
            &correlation,
        )
        .await;
    }
    let request = RecordReadRequest {
        entity_id: route.entity_id.clone(),
        operation_id: route.id.clone(),
        method: route.method,
        context: surface.context,
        selected_fields: readable_fields,
        representation: negotiated_json_representation(&headers),
        adapter: CursorAdapter::Native,
        adapter_origin: None,
        geojson_next_link_prefix: None,
        kind: RecordReadKind::Lookup { selector },
        maximum_records: 2,
        include_actions: None,
        correlation: correlation.clone(),
    };
    match service.records.lookup(request).await {
        Ok(Some(record)) => exact_read_no_store(
            record,
            surface.response_entity,
            public_deployment_prefix(&service),
        ),
        Ok(None) => crate::correlation::note_refusal(lookup_unresolved(), FailedCheck::Visibility),
        Err(ReadServiceError::Unavailable | ReadServiceError::SnapshotUnreadable) => unavailable(),
        Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
        Err(ReadServiceError::CursorInvalid) => cursor_invalid(),
        Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
    }
}

/// The Proposal read authority this caller holds under the selected access
/// profile, for each Proposal Action. A task-grant caller is left out: a
/// revision never names a Proposal to a caller whose Proposal authority is a
/// bounded task grant.
fn proposal_link_access(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    selected: &str,
    acting_for: Option<uuid::Uuid>,
) -> Option<service::ProposalLinkAccess> {
    let mutations = service.mutations.as_ref()?;
    let authorities = service
        .registry
        .actions()
        .actions
        .iter()
        .filter_map(|action| {
            let authority = proposals::authorize(
                &service.registry,
                action,
                claims,
                Some(selected),
                crate::postgres::ProposalAuthorityOperation::Lifecycle(
                    crate::model::ProposalOperation::Get,
                ),
                None,
                proposals::PartySelection::Any,
            )?;
            // The link check names the party the Record read names.
            let mut authority = authority;
            authority.common = authority.common.with_acting_for(acting_for);
            authority
                .task_grant
                .is_none()
                .then(|| (action.id.clone(), authority))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    (!authorities.is_empty()).then(|| service::ProposalLinkAccess {
        mutations: Arc::clone(mutations),
        authorities,
    })
}

async fn revision_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    Path(path): Path<HashMap<String, String>>,
) -> Response {
    let Some(revisions) = &service.revisions else {
        return concealed(FailedCheck::Visibility);
    };
    let options = match QueryOptions::parse(raw_query.as_deref(), false) {
        Ok(options) => options,
        Err(error) => {
            return audited_known_revision_refusal(
                revisions.as_ref(),
                &route,
                &claims,
                path.get("record_id"),
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            if let Some(problem) = refusal.missing_statement_problem(
                &service,
                &route,
                &options,
                &claims,
                &headers,
                |_| true,
            ) {
                return audited_known_revision_refusal(
                    revisions.as_ref(),
                    &route,
                    &claims,
                    None,
                    problem,
                    &correlation,
                )
                .await;
            }
            return audited_revision_concealment(
                revisions.as_ref(),
                &route,
                &options,
                &claims,
                path.get("record_id"),
                &correlation,
                refusal,
            )
            .await;
        }
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        surface.context = surface
            .context
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_revision_refusal(
            revisions.as_ref(),
            &route,
            &surface,
            path.get("record_id"),
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface
        .context
        .bind_access_attribution(surface.response_entity, &headers)
    {
        return audited_revision_refusal(
            revisions.as_ref(),
            &route,
            &surface,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let Some(record_id) = path.get("record_id") else {
        return audited_revision_refusal(
            revisions.as_ref(),
            &route,
            &surface,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    let revision = match route.revision_kind {
        Some(CompiledRevisionKind::List) if !path.contains_key("revision") => None,
        Some(CompiledRevisionKind::Detail) => {
            let Some(value) = path
                .get("revision")
                .and_then(|value| canonical_revision(value))
            else {
                return audited_revision_refusal(
                    revisions.as_ref(),
                    &route,
                    &surface,
                    Some(record_id),
                    concealed(FailedCheck::Visibility),
                    &correlation,
                )
                .await;
            };
            Some(value)
        }
        _ => {
            return audited_revision_refusal(
                revisions.as_ref(),
                &route,
                &surface,
                Some(record_id),
                concealed(FailedCheck::Visibility),
                &correlation,
            )
            .await;
        }
    };
    if !valid_canonical_record_uuid(record_id) {
        return audited_revision_refusal(
            revisions.as_ref(),
            &route,
            &surface,
            Some(record_id),
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    }
    let Some(maximum_records) = route.maximum_records.map(usize::from) else {
        return unavailable();
    };
    if maximum_records == 0
        || maximum_records > usize::from(MAX_REVISION_HISTORY_RECORDS)
        || revision.is_some() && maximum_records != 1
        || revision.is_none() && maximum_records != usize::from(MAX_REVISION_HISTORY_RECORDS)
    {
        return unavailable();
    }
    let proposal_links = proposal_link_access(
        &service,
        &claims,
        surface.context.selected_profile(),
        surface.context.acting_for(),
    );
    let request = RevisionReadRequest {
        entity_id: route.entity_id.clone(),
        operation_id: route.id.clone(),
        method: route.method,
        record_id: record_id.clone(),
        revision,
        context: surface.context,
        selected_fields: surface.readable_fields,
        representation: negotiated_json_representation(&headers),
        maximum_records,
        correlation: correlation.clone(),
        proposal_links,
    };
    match route.revision_kind {
        Some(CompiledRevisionKind::List) => match revisions.list(request).await {
            Ok(Some(response)) => exact_read_no_store(
                response,
                surface.response_entity,
                public_deployment_prefix(&service),
            ),
            Ok(None) => concealed(FailedCheck::Visibility),
            Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
            Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
            Err(_) => unavailable(),
        },
        Some(CompiledRevisionKind::Detail) => match revisions.detail(request).await {
            Ok(Some(response)) => exact_read_no_store(
                response,
                surface.response_entity,
                public_deployment_prefix(&service),
            ),
            Ok(None) => concealed(FailedCheck::Visibility),
            Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
            Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
            Err(_) => unavailable(),
        },
        None => concealed(FailedCheck::Operation),
    }
}

async fn snapshot_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(snapshots) = &service.snapshots else {
        return concealed(FailedCheck::Visibility);
    };
    if let Some(response) =
        refuse_membership_listing_statement(&service, &route, &claims, &headers, &correlation).await
    {
        return response;
    }
    let retired_paging = has_retired_page_parameter(raw_query.as_deref());
    let parsed = if retired_paging {
        QueryOptions::for_admission(raw_query.as_deref())
    } else {
        QueryOptions::parse_snapshot(raw_query.as_deref())
    };
    let options = match parsed {
        Ok(options) => options,
        Err(_) => {
            return audited_known_read_refusal(
                &service,
                &route,
                &claims,
                None,
                concealed(FailedCheck::Visibility),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match admit_record_read(
        &service,
        &route,
        &claims,
        &options,
        &headers,
        None,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        surface.context = surface
            .context
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface
        .context
        .bind_access_attribution(surface.response_entity, &headers)
    {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    if retired_paging {
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            invalid_query_at("query"),
            &correlation,
        )
        .await;
    }
    let query = match read_query(
        &service,
        &route,
        &surface,
        &options,
        None,
        negotiated_json_representation(&headers),
        CursorAdapter::Native,
    )
    .await
    {
        Ok(Some(query)) if surface.read_path.is_none() => query,
        Ok(_) => return unavailable(),
        Err(error) => {
            let response = error.problem();
            return audited_read_refusal_with_reason(
                &service,
                &route,
                &surface,
                None,
                response,
                &correlation,
                matches!(error, ReadQueryError::InvalidAt("$select"))
                    .then_some(ReadRefusalReason::SelectOverreach),
            )
            .await;
        }
    };
    let request = SnapshotReadRequest {
        entity_id: route.entity_id.clone(),
        operation_id: route.id.clone(),
        method: route.method,
        context: surface.context,
        selected_fields: query
            .cursor_binding
            .selected_fields
            .iter()
            .cloned()
            .collect(),
        maximum_records: usize::from(query.page_size) + 1,
        plan: query,
        correlation,
    };
    match snapshots.list(request).await {
        Ok(response) => exact_read_no_store(
            response,
            surface.response_entity,
            public_deployment_prefix(&service),
        ),
        Err(ReadServiceError::Unavailable | ReadServiceError::SnapshotUnreadable) => unavailable(),
        Err(ReadServiceError::FieldEncryptionUnavailable) => field_encryption_unavailable(),
        Err(ReadServiceError::CursorInvalid) => cursor_invalid(),
        Err(ReadServiceError::ActingForNotHeld) => acting_for::acting_for_not_held(),
    }
}

async fn audited_known_revision_refusal(
    revisions: &dyn RevisionReadService,
    route: &CompiledRoute,
    claims: &VerifiedRequestClaims,
    target_record: Option<&String>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    match revisions
        .refusal(RevisionReadRefusal {
            refusal_reason: None,
            method: route.method,
            operation_id: route.id.clone(),
            target_record: target_record.cloned(),
            principal: claims.principal().map(str::to_owned),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
            audit_context: crate::audit::RequestAuditContext::from_claims(claims),
            selected_access_profile: None,
            purpose_present: claims.purpose().is_some(),
            acting_for: None,
            party_basis: None,
            correlation: correlation.clone(),
        })
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

async fn audited_revision_refusal(
    revisions: &dyn RevisionReadService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    target_record: Option<&String>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    match revisions
        .refusal(RevisionReadRefusal {
            refusal_reason: None,
            method: route.method,
            operation_id: route.id.clone(),
            target_record: target_record.cloned(),
            principal: surface.context.principal().map(str::to_owned),
            caller_issuer: surface.context.caller_issuer().map(str::to_owned),
            audit_context: surface.context.audit_context().cloned(),
            selected_access_profile: Some(surface.context.selected_profile().to_owned()),
            purpose_present: surface.context.purpose().is_some(),
            acting_for: surface.context.acting_for(),
            party_basis: surface.context.read_party_basis(),
            correlation: correlation.clone(),
        })
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

async fn audited_revision_concealment(
    revisions: &dyn RevisionReadService,
    route: &CompiledRoute,
    options: &QueryOptions,
    claims: &VerifiedRequestClaims,
    target_record: Option<&String>,
    correlation: &RequestCorrelation,
    refusal: RouteRefusal,
) -> Response {
    let selected_access_profile = options.access_profile().and_then(|profile| {
        route
            .access_profiles
            .iter()
            .any(|candidate| candidate == profile)
            .then_some(profile.clone())
    });
    match revisions
        .refusal(RevisionReadRefusal {
            refusal_reason: Some(refusal.reason),
            method: route.method,
            operation_id: route.id.clone(),
            target_record: target_record.cloned(),
            principal: claims.principal().map(str::to_owned),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
            audit_context: crate::audit::RequestAuditContext::from_claims(claims),
            selected_access_profile,
            purpose_present: claims.purpose().is_some(),
            acting_for: None,
            party_basis: None,
            correlation: correlation.clone(),
        })
        .await
    {
        Ok(()) => profile_not_authorized(refusal.check),
        Err(_) => unavailable(),
    }
}

async fn audited_known_read_refusal(
    service: &HttpService,
    route: &CompiledRoute,
    claims: &VerifiedRequestClaims,
    target_record: Option<&String>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    match service
        .read_refusal(
            route.operation,
            RecordReadRefusal {
                refusal_reason: None,
                method: route.method,
                operation_id: route.id.clone(),
                target_record: target_record.cloned(),
                principal: claims.principal().map(str::to_owned),
                caller_issuer: claims.caller_issuer().map(str::to_owned),
                audit_context: crate::audit::RequestAuditContext::from_claims(claims),
                selected_access_profile: None,
                purpose_present: claims.purpose().is_some(),
                acting_for: None,
                party_basis: None,
                correlation: correlation.clone(),
            },
        )
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

async fn audited_read_refusal(
    service: &HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    target_record: Option<&String>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    audited_read_refusal_with_reason(
        service,
        route,
        surface,
        target_record,
        response,
        correlation,
        None,
    )
    .await
}

async fn audited_read_refusal_with_reason(
    service: &HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    target_record: Option<&String>,
    response: Response,
    correlation: &RequestCorrelation,
    reason: Option<ReadRefusalReason>,
) -> Response {
    match service
        .read_refusal(
            route.operation,
            RecordReadRefusal {
                refusal_reason: reason,
                method: route.method,
                operation_id: route.id.clone(),
                target_record: target_record.cloned(),
                principal: surface.context.principal().map(str::to_owned),
                caller_issuer: surface.context.caller_issuer().map(str::to_owned),
                audit_context: surface.context.audit_context().cloned(),
                selected_access_profile: Some(surface.context.selected_profile().to_owned()),
                purpose_present: surface.context.purpose().is_some(),
                acting_for: surface.context.acting_for(),
                party_basis: surface.context.read_party_basis(),
                correlation: correlation.clone(),
            },
        )
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

async fn audited_read_concealment(
    service: &HttpService,
    route: &CompiledRoute,
    options: &QueryOptions,
    claims: &VerifiedRequestClaims,
    target_record: Option<&String>,
    correlation: &RequestCorrelation,
    refusal: RouteRefusal,
) -> Response {
    let selected_access_profile = options.access_profile().and_then(|profile| {
        route
            .access_profiles
            .iter()
            .any(|candidate| candidate == profile)
            .then_some(profile.clone())
    });
    match service
        .read_refusal(
            route.operation,
            RecordReadRefusal {
                refusal_reason: Some(refusal.reason),
                method: route.method,
                operation_id: route.id.clone(),
                target_record: target_record.cloned(),
                principal: claims.principal().map(str::to_owned),
                caller_issuer: claims.caller_issuer().map(str::to_owned),
                audit_context: crate::audit::RequestAuditContext::from_claims(claims),
                selected_access_profile,
                purpose_present: claims.purpose().is_some(),
                acting_for: None,
                party_basis: None,
                correlation: correlation.clone(),
            },
        )
        .await
    {
        Ok(()) => profile_not_authorized(refusal.check),
        Err(_) => unavailable(),
    }
}

async fn create_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &route,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return audited_mutation_refusal_response(
                mutations,
                &route,
                &options,
                &claims,
                None,
                &correlation,
                refusal.mutation_admission_problem(&service, &route, &options, &claims, &headers),
            )
            .await;
        }
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        let refused_context = surface
            .context
            .clone()
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_mutation_refusal(
            mutations,
            &route,
            &refused_context,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface.context.bind_access_reason(&headers) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let idempotency_key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                None,
                response,
                &correlation,
            )
            .await;
        }
    };
    if !single_content_type(&headers, "application/json") {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    let Ok(body) = bounded_body(body).await else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let data = match parse_create_body(&body) {
        Ok(data) => data,
        Err(location) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                None,
                body_refusal(location),
                &correlation,
            )
            .await;
        }
    };
    match mutations
        .create(CreateMutationInput {
            route_id: &route.id,
            idempotency_key,
            context: &surface.context,
            entity_id: &route.entity_id,
            data,
            response_fields: surface.readable_fields.clone(),
            representation: negotiated_record_representation(&headers),
            correlation: &correlation,
        })
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            Some(surface.response_entity),
            public_deployment_prefix(&service),
            service.field_encryption.as_deref(),
        ),
        Err(error) => direct_write_problem(
            error,
            &service,
            &claims,
            &route.entity_id,
            &surface.readable_fields,
            &correlation,
        ),
    }
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn patch_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(path): Path<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Some(record_id) = path.get("record_id") else {
        return invalid_request();
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &route,
            &QueryOptions::default(),
            &claims,
            Some(record_id.as_str()),
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return audited_mutation_refusal_response(
                mutations,
                &route,
                &options,
                &claims,
                Some(record_id.as_str()),
                &correlation,
                refusal.mutation_admission_problem(&service, &route, &options, &claims, &headers),
            )
            .await;
        }
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        let refused_context = surface
            .context
            .clone()
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_mutation_refusal(
            mutations,
            &route,
            &refused_context,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface.context.bind_access_reason(&headers) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let idempotency_key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                Some(record_id.as_str()),
                response,
                &correlation,
            )
            .await;
        }
    };
    let Some(if_match) = single_header(&headers, IF_MATCH.as_str()) else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            precondition_required(),
            &correlation,
        )
        .await;
    };
    if !valid_if_match(if_match) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            precondition_failed(),
            &correlation,
        )
        .await;
    }
    if !single_content_type(&headers, "application/json-patch+json") {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    let Ok(body) = bounded_body(body).await else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let Ok(document) = parse_json_strict(&body) else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let patch = match parse_json_patch_document(document) {
        Ok(patch) => patch,
        Err(error) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                Some(record_id.as_str()),
                mutation_problem(error),
                &correlation,
            )
            .await;
        }
    };
    match mutations
        .patch(
            ConditionalMutationInput {
                route_id: &route.id,
                idempotency_key,
                if_match,
                context: &surface.context,
                entity_id: &route.entity_id,
                record_id,
                response_fields: surface.readable_fields.clone(),
                representation: negotiated_record_representation(&headers),
                correlation: &correlation,
            },
            patch,
        )
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            Some(surface.response_entity),
            public_deployment_prefix(&service),
            service.field_encryption.as_deref(),
        ),
        Err(error) => direct_write_problem(
            error,
            &service,
            &claims,
            &route.entity_id,
            &surface.readable_fields,
            &correlation,
        ),
    }
}

async fn batch_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &route,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return audited_mutation_refusal_response(
                mutations,
                &route,
                &options,
                &claims,
                None,
                &correlation,
                refusal.mutation_admission_problem(&service, &route, &options, &claims, &headers),
            )
            .await;
        }
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        let refused_context = surface
            .context
            .clone()
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_mutation_refusal(
            mutations,
            &route,
            &refused_context,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface.context.bind_access_reason(&headers) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let Some(batch) = surface.entity.batch.as_ref() else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let idempotency_key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                None,
                response,
                &correlation,
            )
            .await;
        }
    };
    if headers.contains_key(IF_MATCH) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            unexpected_batch_if_match(),
            &correlation,
        )
        .await;
    }
    if !single_content_type(&headers, "application/json") {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    let Ok(body) = bounded_body_to(body, batch.maximum_bytes as usize).await else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let parsed = match parse_batch_body(&body, usize::from(batch.maximum_items)) {
        Ok(parsed) => parsed,
        Err(refusal) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                None,
                refusal.into_response(),
                &correlation,
            )
            .await;
        }
    };
    match mutations
        .batch(BatchMutationInput {
            route_id: &route.id,
            idempotency_key,
            context: &surface.context,
            entity_id: &route.entity_id,
            items: parsed.items,
            change_context: parsed.change_context,
            response_fields: surface.readable_fields.clone(),
            body_bytes: body.len(),
            correlation: &correlation,
        })
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            Some(surface.response_entity),
            public_deployment_prefix(&service),
            service.field_encryption.as_deref(),
        ),
        Err(error) => direct_write_problem(
            error,
            &service,
            &claims,
            &route.entity_id,
            &surface.readable_fields,
            &correlation,
        ),
    }
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn tombstone_dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(path): Path<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Some(record_id) = path.get("record_id") else {
        return invalid_request();
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &route,
            &QueryOptions::default(),
            &claims,
            Some(record_id.as_str()),
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return audited_mutation_refusal_response(
                mutations,
                &route,
                &options,
                &claims,
                Some(record_id.as_str()),
                &correlation,
                refusal.mutation_admission_problem(&service, &route, &options, &claims, &headers),
            )
            .await;
        }
    };
    if let Err(error) =
        acting_for::bind_record_acting_for(&service.registry, &mut surface, &claims, &headers)
    {
        let refused_context = surface
            .context
            .clone()
            .with_acting_for(acting_for::acting_for_binding_party(&error));
        return audited_mutation_refusal(
            mutations,
            &route,
            &refused_context,
            None,
            acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface.context.bind_access_reason(&headers) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            None,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let idempotency_key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return audited_mutation_refusal(
                mutations,
                &route,
                &surface.context,
                Some(record_id.as_str()),
                response,
                &correlation,
            )
            .await;
        }
    };
    let Some(if_match) = single_header(&headers, IF_MATCH.as_str()) else {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            precondition_required(),
            &correlation,
        )
        .await;
    };
    if !valid_if_match(if_match) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            precondition_failed(),
            &correlation,
        )
        .await;
    }
    if headers.contains_key(CONTENT_TYPE) {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    if !body_is_empty(body).await {
        return audited_mutation_refusal(
            mutations,
            &route,
            &surface.context,
            Some(record_id.as_str()),
            invalid_request(),
            &correlation,
        )
        .await;
    }
    match mutations
        .tombstone(ConditionalMutationInput {
            route_id: &route.id,
            idempotency_key,
            if_match,
            context: &surface.context,
            entity_id: &route.entity_id,
            record_id,
            response_fields: surface.readable_fields.clone(),
            representation: negotiated_record_representation(&headers),
            correlation: &correlation,
        })
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            Some(surface.response_entity),
            public_deployment_prefix(&service),
            service.field_encryption.as_deref(),
        ),
        Err(error) => direct_write_problem(
            error,
            &service,
            &claims,
            &route.entity_id,
            &surface.readable_fields,
            &correlation,
        ),
    }
}

async fn audited_mutation_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    route: &CompiledRoute,
    context: &AuthorizedRequestContext,
    target_record: Option<&str>,
    response: Response,
    correlation: &RequestCorrelation,
) -> Response {
    match mutations
        .record_refusal(crate::audit::HttpRefusalAudit {
            refusal_reason: None,
            context: context.audit_context().cloned(),
            method: route.method.into(),
            operation_id: &route.id,
            target_record,
            action_id: None,
            principal: context.principal(),
            caller_issuer: context.caller_issuer(),
            selected_access_profile: Some(context.selected_profile()),
            purpose_present: context.purpose().is_some(),
            acting_for: context.acting_for(),
            correlation,
        })
        .await
    {
        Ok(()) => response,
        Err(_) => mutation_problem(MutationError::Unavailable),
    }
}

async fn audited_mutation_concealment(
    mutations: &crate::postgres::PostgresRecordMutationService,
    route: &CompiledRoute,
    options: &QueryOptions,
    claims: &VerifiedRequestClaims,
    target_record: Option<&str>,
    correlation: &RequestCorrelation,
    check: FailedCheck,
) -> Response {
    audited_mutation_refusal_response(
        mutations,
        route,
        options,
        claims,
        target_record,
        correlation,
        concealed(check),
    )
    .await
}

async fn audited_mutation_admission_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    route: &CompiledRoute,
    options: &QueryOptions,
    claims: &VerifiedRequestClaims,
    target_record: Option<&str>,
    correlation: &RequestCorrelation,
    check: FailedCheck,
) -> Response {
    audited_mutation_refusal_response(
        mutations,
        route,
        options,
        claims,
        target_record,
        correlation,
        profile_not_authorized(check),
    )
    .await
}

async fn audited_mutation_refusal_response(
    mutations: &crate::postgres::PostgresRecordMutationService,
    route: &CompiledRoute,
    options: &QueryOptions,
    claims: &VerifiedRequestClaims,
    target_record: Option<&str>,
    correlation: &RequestCorrelation,
    response: Response,
) -> Response {
    // Only a profile the compiled route grants may reach the journal, so an
    // unknown caller-supplied value is recorded as absent.
    let selected_profile = match options.access_profile() {
        Some(profile) => route
            .access_profiles
            .iter()
            .any(|candidate| candidate == profile)
            .then_some(profile.as_str()),
        None => route.default_access_profile.as_deref(),
    };
    match mutations
        .record_refusal(crate::audit::HttpRefusalAudit {
            refusal_reason: None,
            context: crate::audit::RequestAuditContext::from_claims(claims),
            method: route.method.into(),
            operation_id: &route.id,
            target_record,
            action_id: None,
            principal: claims.principal(),
            caller_issuer: claims.caller_issuer(),
            selected_access_profile: selected_profile,
            purpose_present: claims.purpose().is_some(),
            acting_for: None,
            correlation,
        })
        .await
    {
        Ok(()) => response,
        Err(_) => mutation_problem(MutationError::Unavailable),
    }
}

async fn not_found(
    State(service): State<Arc<HttpService>>,
    claims: Option<Authenticated>,
    Extension(correlation): Extension<RequestCorrelation>,
    uri: axum::http::Uri,
    method: axum::http::Method,
) -> Response {
    // Without verified claims there is no caller whose statistics refusal the
    // journal could hold, so the request takes the concealed answer.
    match claims {
        Some(Authenticated(claims))
            if uri.path().starts_with("/v1/statistics/") && service.statistics.is_some() =>
        {
            statistics::unknown(&service, &claims, &correlation, &method).await
        }
        _ => unknown_route(),
    }
}

struct AuthorizedSurface<'a> {
    route: &'a CompiledRoute,
    entity: &'a CompiledEntity,
    response_entity: &'a CompiledEntity,
    context: AuthorizedRequestContext,
    readable_fields: BTreeSet<String>,
    read_path: Option<&'a CompiledReadPath>,
    admitted_profiles: Vec<String>,
}

fn visible_surfaces<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    check_claims: ProfileClaimCheck,
) -> Vec<AuthorizedSurface<'a>> {
    service
        .registry
        .routes()
        .routes
        .iter()
        .filter(|route| served_operation(service, route))
        .filter_map(|route| fit_route(service, route, claims, options, true, check_claims).ok())
        .collect()
}

fn visible_openapi_surfaces<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Vec<AuthorizedSurface<'a>> {
    service
        .registry
        .routes()
        .routes
        .iter()
        .filter(|route| served_operation(service, route))
        .filter_map(|route| {
            let entity = service.registry.entities().get(&route.entity_id)?;
            let check_claims = if crate::artifacts::record_accepts_statements(route, entity) {
                check_record_profile_claims
            } else {
                authorize_profile_claims
            };
            fit_route(service, route, claims, options, true, check_claims).ok()
        })
        .collect()
}

/// Whether the caller may observe, under a profile admitted on `surface`, an
/// Action that its read reports beside a Record.
fn caller_may_observe_actions(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    surface: &AuthorizedSurface<'_>,
) -> bool {
    service.registry.actions().actions.iter().any(|action| {
        crate::artifacts::read_reports_action(
            surface.route,
            surface.entity,
            surface.response_entity,
            action,
        ) && surface.admitted_profiles.iter().any(|profile| {
            actions::availability::action_authorized_for_profile(service, action, profile, claims)
        })
    })
}

fn admitted_readable_fields(surface: &AuthorizedSurface<'_>) -> BTreeSet<String> {
    if surface.admitted_profiles.len() <= 1 {
        return surface.readable_fields.clone();
    }
    let mut fields = BTreeSet::new();
    for profile_id in &surface.admitted_profiles {
        let Some(profile) = surface.entity.access_profiles.get(profile_id) else {
            continue;
        };
        if let Some(read_path) = surface.read_path {
            if let Some(grant) = profile
                .read_paths
                .iter()
                .find(|grant| grant.path == read_path.id)
            {
                fields.extend(grant.readable_fields.iter().cloned());
            }
        } else {
            fields.extend(
                profile
                    .readable_fields
                    .iter()
                    .filter(|field| {
                        surface.route.operation != Operation::Snapshot
                            || surface
                                .entity
                                .stored_fields
                                .iter()
                                .any(|stored| stored.logical.id == **field)
                    })
                    .cloned(),
            );
        }
    }
    fields
}

fn visible_metadata_entries_from_surfaces<'a>(
    service: &'a HttpService,
    surfaces: &'a [AuthorizedSurface<'a>],
) -> Vec<(
    &'a CompiledMetadataEntity,
    &'a CompiledMetadataEntry,
    &'a [String],
)> {
    surfaces
        .iter()
        .filter_map(|surface| {
            let (entity, entry) = metadata_entry_for_surface(service, surface)?;
            Some((entity, entry, surface.admitted_profiles.as_slice()))
        })
        .collect()
}

fn metadata_entry_for_surface<'a>(
    service: &'a HttpService,
    surface: &AuthorizedSurface<'_>,
) -> Option<(&'a CompiledMetadataEntity, &'a CompiledMetadataEntry)> {
    let entity = service
        .registry
        .metadata()
        .entities
        .iter()
        .find(|entity| entity.id == surface.route.entity_id)?;
    let entry = entity.entries.iter().find(|entry| {
        entry.route_id == surface.route.id
            && entry.operation == surface.route.operation
            && entry.access_profile == surface.context.selected_profile()
            && entry.response_entity_id == surface.response_entity.id
            && entry.readable_fields == surface.readable_fields
    })?;
    Some((entity, entry))
}

/// A route the caller was not admitted to. The reason is the audit journal's
/// closed vocabulary. The check is the operator's, and it names which
/// admission rule refused, which the reason alone cannot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RouteRefusal {
    pub(crate) reason: ReadRefusalReason,
    pub(crate) check: FailedCheck,
}

impl RouteRefusal {
    fn mutation_admission_problem(
        self,
        service: &HttpService,
        route: &CompiledRoute,
        options: &QueryOptions,
        claims: &VerifiedRequestClaims,
        headers: &HeaderMap,
    ) -> Response {
        self.missing_statement_problem(service, route, options, claims, headers, |_| true)
            .unwrap_or_else(|| profile_not_authorized(self.check))
    }

    // Explain only an explicit or uniquely fitting statement grant after
    // ordinary admission fails. Checking claims here must neither declare
    // a scope refusal nor construct an authorized surface.
    fn missing_statement_problem(
        self,
        service: &HttpService,
        route: &CompiledRoute,
        options: &QueryOptions,
        claims: &VerifiedRequestClaims,
        headers: &HeaderMap,
        allows_read: impl FnOnce(&AccessProfileSource) -> bool,
    ) -> Option<Response> {
        if self.reason != ReadRefusalReason::ProfileAdmission
            || headers.contains_key(ACTING_FOR_ACTOR_HEADER)
        {
            return None;
        }
        let access = access_entry_for_route(service, route)?;
        let entity = service.registry.entities().get(&route.entity_id)?;
        let read_path = read_path_for_route(service, route);
        let explicit = options.access_profile();
        let mut fitting = route_candidate_profiles(access, route)
            .into_iter()
            .filter(|&id| explicit.is_none_or(|selected| selected == id))
            .filter(|id| claims.reaches_profile(id))
            .filter_map(|id| entity.access_profiles.get(id))
            .filter(|profile| match read_path {
                Some((path, _)) => profile.read_paths.iter().any(|grant| grant.path == path.id),
                None => profile.operations.contains(&route.operation),
            })
            .filter(|profile| {
                profile.acting_for.is_some()
                    && check_profile_claims(profile, claims).is_ok()
                    && task_grant_binding(profile, claims).is_ok()
            });
        // A slot grant can restrict a read, never select its profile.
        let profile = fitting.next()?;
        (fitting.next().is_none() && allows_read(profile))
            .then(|| fixed_problem(ProblemCode::RequestActingForStatementRequired))
    }

    const fn surface(check: FailedCheck) -> Self {
        Self {
            reason: ReadRefusalReason::SurfaceUnavailable,
            check,
        }
    }

    const fn admission(refusal: ClaimRefusal) -> Self {
        Self {
            reason: ReadRefusalReason::ProfileAdmission,
            check: refusal.check,
        }
    }

    const fn admission_check(check: FailedCheck) -> Self {
        Self {
            reason: ReadRefusalReason::ProfileAdmission,
            check,
        }
    }

    const fn select_overreach() -> Self {
        Self {
            reason: ReadRefusalReason::SelectOverreach,
            check: FailedCheck::Disclosure,
        }
    }
}

/// Outcome of selecting and checking an access profile on a route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RouteAdmissionError {
    Refused(RouteRefusal),
    Ambiguous(Vec<String>),
}

#[cfg(test)]
fn authorize_route<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Option<AuthorizedSurface<'a>> {
    authorize_route_with_reason(service, route, claims, options).ok()
}

fn authorize_route_for_discovery<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Option<AuthorizedSurface<'a>> {
    fit_route(
        service,
        route,
        claims,
        options,
        true,
        authorize_profile_claims,
    )
    .ok()
}

fn authorize_route_with_reason<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    fit_route(
        service,
        route,
        claims,
        options,
        false,
        authorize_profile_claims,
    )
}

fn visible_proposal_operations(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    include: fn(&crate::model::CompiledProposalPermission) -> bool,
) -> BTreeSet<(String, String, crate::model::ProposalOperation)> {
    let mut visible = BTreeSet::new();
    if service.mutations.is_none() {
        return visible;
    }
    for action in &service.registry.actions().actions {
        let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        for grant in &proposal.permissions {
            if !include(grant)
                || !claims.reaches_profile(&grant.profile_id)
                || options
                    .access_profile()
                    .is_some_and(|selected| selected != &grant.profile_id)
            {
                continue;
            }
            for operation in &grant.operations {
                if proposals::check_candidate(
                    &service.registry,
                    action,
                    claims,
                    &grant.profile_id,
                    crate::postgres::ProposalAuthorityOperation::Lifecycle(*operation),
                )
                .is_ok()
                {
                    visible.insert((action.id.clone(), grant.profile_id.clone(), *operation));
                }
            }
        }
    }
    visible
}

fn route_candidate_profiles<'a>(
    access: &'a crate::model::CompiledAccessEntry,
    route: &'a CompiledRoute,
) -> Vec<&'a str> {
    let mut candidates = route
        .access_profiles
        .iter()
        .filter(|id| access.profile_ids.contains(id.as_str()))
        .map(String::as_str)
        .collect::<Vec<_>>();
    candidates.sort_unstable();
    candidates.dedup();
    candidates
}

fn select_surface_by_fit<'a>(
    candidates: &[&str],
    default_profile_id: Option<&str>,
    explicit: Option<&str>,
    claims: &VerifiedRequestClaims,
    discovery: bool,
    entity: &'a CompiledEntity,
    mut try_profile: impl FnMut(&str) -> Result<AuthorizedSurface<'a>, RouteRefusal>,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    if let Some(selected) = explicit {
        if !claims.reaches_profile(selected) || !candidates.contains(&selected) {
            return Err(RouteAdmissionError::Refused(RouteRefusal::surface(
                FailedCheck::AccessProfile,
            )));
        }
        return try_profile(selected).map_err(RouteAdmissionError::Refused);
    }
    let mut admitted: Vec<AuthorizedSurface<'a>> = Vec::new();
    let mut default_refusal: Option<(&str, RouteRefusal)> = None;
    let mut first_refusal: Option<(&str, RouteRefusal)> = None;
    for &candidate in candidates.iter().filter(|id| claims.reaches_profile(id)) {
        match try_profile(candidate) {
            Ok(surface) => admitted.push(surface),
            Err(refusal) => {
                if default_profile_id == Some(candidate) {
                    default_refusal = Some((candidate, refusal));
                }
                if first_refusal.is_none() {
                    first_refusal = Some((candidate, refusal));
                }
            }
        }
    }
    if admitted.is_empty() {
        let (chosen_id, refusal) = default_refusal
            .or(first_refusal)
            .map(|(id, r)| (Some(id), r))
            .unwrap_or((None, RouteRefusal::surface(FailedCheck::AccessProfile)));
        if refusal.check == FailedCheck::Scope {
            if let Some(profile) = chosen_id.and_then(|id| entity.access_profiles.get(id)) {
                claims.declare_scope_refusal(&profile.required_scopes, Some(&profile.id));
            }
        } else {
            claims.clear_declared_scope();
        }
        return Err(RouteAdmissionError::Refused(refusal));
    }
    claims.clear_declared_scope();
    let admitted_ids = admitted
        .iter()
        .map(|surface| surface.context.selected_profile().to_owned())
        .collect::<Vec<_>>();
    if admitted.len() == 1 {
        let mut surface = admitted.remove(0);
        surface.admitted_profiles = admitted_ids;
        return Ok(surface);
    }
    if let Some(default_id) = default_profile_id {
        if let Some(position) = admitted
            .iter()
            .position(|surface| surface.context.selected_profile() == default_id)
        {
            let mut surface = admitted.remove(position);
            surface.admitted_profiles = admitted_ids;
            return Ok(surface);
        }
    }
    if discovery {
        let mut surface = admitted.remove(0);
        surface.admitted_profiles = admitted_ids;
        return Ok(surface);
    }
    Err(RouteAdmissionError::Ambiguous(admitted_ids))
}

/// Only Record handlers that bind the selected grant with `bind_record_acting_for`
/// before use may consider a statement. Relationship reads bind the root grant.
/// On a membership source, only reads of specific Records may use a statement.
/// Batch Get uses the same Get grant for supplied IDs.
fn select_record_route<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    headers: &HeaderMap,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    if !headers.contains_key(ACTING_FOR_ACTOR_HEADER)
        || (!matches!(
            route.operation,
            Operation::Get | Operation::Lookup | Operation::Revisions
        ) && is_membership_source(service, route))
    {
        return authorize_route_with_reason(service, route, claims, options);
    }
    fit_route(
        service,
        route,
        claims,
        options,
        false,
        check_record_profile_claims,
    )
}

fn authorize_direct_route_mode<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    discovery: bool,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    fit_direct_route(
        service,
        route,
        claims,
        options,
        discovery,
        authorize_profile_claims,
    )
}

type ProfileClaimCheck = fn(
    &AccessProfileSource,
    &VerifiedRequestClaims,
) -> Result<Vec<VerifiedRowBoundary>, ClaimRefusal>;

fn fit_direct_route<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    discovery: bool,
    check_claims: ProfileClaimCheck,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    if claims.grant().is_none()
        && (claims.actor_subject().is_some()
            || claims.actor_kind() == Some(registry_platform_oidc::ActorKind::Agent))
        && matches!(
            route.operation,
            Operation::Create
                | Operation::Patch
                | Operation::Tombstone
                | Operation::Batch
                | Operation::Import
        )
    {
        return Err(RouteAdmissionError::Refused(RouteRefusal::surface(
            FailedCheck::TaskGrantMissing,
        )));
    }
    let access = access_entry_for_route(service, route).ok_or(RouteAdmissionError::Refused(
        RouteRefusal::surface(FailedCheck::AccessProfile),
    ))?;
    let entity =
        service
            .registry
            .entities()
            .get(&route.entity_id)
            .ok_or(RouteAdmissionError::Refused(RouteRefusal::surface(
                FailedCheck::AccessProfile,
            )))?;
    let candidates = route_candidate_profiles(access, route);
    select_surface_by_fit(
        &candidates,
        access.default_profile_id.as_deref(),
        options.access_profile().map(String::as_str),
        claims,
        discovery,
        entity,
        |selected_profile| {
            let profile = entity
                .access_profiles
                .get(selected_profile)
                .ok_or(RouteRefusal::surface(FailedCheck::AccessProfile))?;
            if !profile.operations.contains(&route.operation) {
                return Err(RouteRefusal::surface(FailedCheck::Operation));
            }
            if route.operation == Operation::Revisions && !profile.revision_access {
                return Err(RouteRefusal::surface(FailedCheck::Operation));
            }
            let row_boundaries = check_claims(profile, claims).map_err(RouteRefusal::admission)?;
            let readable_fields = profile
                .readable_fields
                .iter()
                .filter(|field| {
                    route.operation != Operation::Snapshot
                        || entity
                            .stored_fields
                            .iter()
                            .any(|stored| stored.logical.id == **field)
                })
                .cloned()
                .collect();
            let context = AuthorizedRequestContext::new(
                claims.principal().map(str::to_owned),
                claims.purpose().map(str::to_owned),
                selected_profile.to_owned(),
                row_boundaries,
            )
            .with_task_grant(task_grant_binding(profile, claims).map_err(RouteRefusal::admission)?)
            .with_audit_context(claims)
            .with_recipients(claims)
            .with_access_reason_requirement(profile.require_access_reason);
            let context = if matches!(
                route.operation,
                Operation::Create | Operation::Patch | Operation::Batch | Operation::Import
            ) {
                with_reference_contexts(service, context, claims, entity, check_claims)
            } else {
                context
            };
            Ok(AuthorizedSurface {
                route,
                entity,
                response_entity: entity,
                context,
                readable_fields,
                read_path: None,
                admitted_profiles: vec![selected_profile.to_owned()],
            })
        },
    )
}

fn fit_route<'a>(
    service: &'a HttpService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    discovery: bool,
    check_claims: ProfileClaimCheck,
) -> Result<AuthorizedSurface<'a>, RouteAdmissionError> {
    let Some((read_path, response_entity)) = read_path_for_route(service, route) else {
        return fit_direct_route(service, route, claims, options, discovery, check_claims);
    };
    let access = access_entry_for_route(service, route).ok_or(RouteAdmissionError::Refused(
        RouteRefusal::surface(FailedCheck::AccessProfile),
    ))?;
    let entity =
        service
            .registry
            .entities()
            .get(&route.entity_id)
            .ok_or(RouteAdmissionError::Refused(RouteRefusal::surface(
                FailedCheck::AccessProfile,
            )))?;
    let candidates = route_candidate_profiles(access, route);
    select_surface_by_fit(
        &candidates,
        access.default_profile_id.as_deref(),
        options.access_profile().map(String::as_str),
        claims,
        discovery,
        entity,
        |selected_profile| {
            let profile = entity
                .access_profiles
                .get(selected_profile)
                .ok_or(RouteRefusal::surface(FailedCheck::AccessProfile))?;
            let grant = profile
                .read_paths
                .iter()
                .find(|grant| grant.path == read_path.id)
                .ok_or(RouteRefusal::surface(FailedCheck::Operation))?;
            if route.operation != Operation::List
                || route.query_kind != Some(CompiledQueryKind::List)
            {
                return Err(RouteRefusal::surface(FailedCheck::Operation));
            }
            let row_boundaries = check_claims(profile, claims).map_err(RouteRefusal::admission)?;
            let readable_fields = grant.readable_fields.iter().cloned().collect();
            Ok(AuthorizedSurface {
                route,
                entity,
                response_entity,
                context: AuthorizedRequestContext::new(
                    claims.principal().map(str::to_owned),
                    claims.purpose().map(str::to_owned),
                    selected_profile.to_owned(),
                    row_boundaries,
                )
                .with_task_grant(
                    task_grant_binding(profile, claims).map_err(RouteRefusal::admission)?,
                )
                .with_audit_context(claims)
                .with_recipients(claims)
                .with_access_reason_requirement(profile.require_access_reason),
                readable_fields,
                read_path: Some(read_path),
                admitted_profiles: vec![selected_profile.to_owned()],
            })
        },
    )
}

/// A direct write names a referenced record only if the caller can read it.
/// Resolve the caller's context on each Record type this one references, as
/// that type's `get` route would, or under the profile's `reference` grant
/// there, so the write can check each record it names. A type the caller
/// cannot read gets no context, and naming one of its records is refused.
/// Only the target's row boundaries are used in the write transaction,
/// under the party and actor bound to the write itself.
fn with_reference_contexts(
    service: &HttpService,
    mut context: AuthorizedRequestContext,
    claims: &VerifiedRequestClaims,
    entity: &crate::model::CompiledEntity,
    check_claims: ProfileClaimCheck,
) -> AuthorizedRequestContext {
    let targets = entity
        .fields
        .values()
        .filter_map(|field| match &field.field_type {
            crate::contract::FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for target in targets {
        let reference_grant = service
            .registry
            .entities()
            .get(target)
            .and_then(|entity| entity.access_profiles.get(context.selected_profile()))
            .filter(|profile| profile.operations.contains(&Operation::Reference));
        let authorized = if let Some(profile) = reference_grant {
            reference_grant_context(profile, claims, check_claims)
        } else {
            let Some(route) = service.registry.routes().routes.iter().find(|route| {
                route.entity_id == target
                    && route.operation == Operation::Get
                    && route.method == crate::model::HttpMethod::Get
            }) else {
                continue;
            };
            let mut options = QueryOptions::default();
            options.parsed.access_profile = Some(context.selected_profile().to_owned());
            fit_direct_route(service, route, claims, &options, false, check_claims)
                .map(|surface| surface.context)
                .map_err(drop)
        };
        match authorized {
            Ok(reference) => context = context.with_reference_context(target, reference),
            // Without a context every reference to this type answers as a
            // missing record would, so say why without naming any record.
            Err(_) => tracing::warn!(
                reason = "reference-target-unauthorized",
                record_type = target,
                access_profile = context.selected_profile(),
                "this profile cannot read the referenced Record type under these claims, so a direct write naming one of its records answers as if the record were missing"
            ),
        }
    }
    context
}

/// The caller's context under a `reference` grant, admitted as an explicit
/// selection of its profile on a route would be: the token reaches the
/// profile and carries the claims its row boundaries and task grant need.
/// The grant has no route, so no route lookup or field selection applies.
fn reference_grant_context(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
    check_claims: ProfileClaimCheck,
) -> Result<AuthorizedRequestContext, ()> {
    if !claims.reaches_profile(&profile.id) {
        return Err(());
    }
    let row_boundaries = check_claims(profile, claims).map_err(drop)?;
    Ok(AuthorizedRequestContext::new(
        claims.principal().map(str::to_owned),
        claims.purpose().map(str::to_owned),
        profile.id.clone(),
        row_boundaries,
    )
    .with_task_grant(task_grant_binding(profile, claims).map_err(drop)?)
    .with_audit_context(claims)
    .with_recipients(claims)
    .with_access_reason_requirement(profile.require_access_reason))
}

fn access_entry_for_route<'a>(
    service: &'a HttpService,
    route: &CompiledRoute,
) -> Option<&'a crate::model::CompiledAccessEntry> {
    service
        .registry
        .access()
        .entries
        .iter()
        .find(|entry| entry.route_id == route.id && entry.operation == route.operation)
        .or_else(|| {
            if route.id.contains(".path.") {
                return None;
            }
            service.registry.access().entries.iter().find(|entry| {
                entry.entity_id == route.entity_id && entry.operation == route.operation
            })
        })
}

fn read_path_for_route<'a>(
    service: &'a HttpService,
    route: &CompiledRoute,
) -> Option<(&'a CompiledReadPath, &'a CompiledEntity)> {
    let entity = service.registry.entities().get(&route.entity_id)?;
    let path = entity.read_paths.values().find(|path| {
        route.id == format!("records.{}.path.{}", entity.id, path.id)
            && route.path == format!("/v1/records/{}/{{record_id}}/{}", entity.route, path.route)
    })?;
    let response_entity = service.registry.entities().get(&path.to)?;
    Some((path, response_entity))
}

fn served_operation(service: &HttpService, route: &CompiledRoute) -> bool {
    match route.operation {
        // The ingestion-run surface serves an import grant; the route itself
        // is never mounted and never listed as an operation. A reference
        // grant has no route.
        Operation::Invoke | Operation::Start | Operation::Import | Operation::Reference => false,
        Operation::Get | Operation::List => true,
        Operation::Lookup => true,
        Operation::Create => service.mutations.is_some(),
        Operation::Batch => {
            service.mutations.is_some()
                && service
                    .registry
                    .entities()
                    .get(&route.entity_id)
                    .is_some_and(|entity| entity.batch.is_some())
        }
        Operation::Patch => {
            service.mutations.is_some()
                && service
                    .registry
                    .entities()
                    .get(&route.entity_id)
                    .is_some_and(|entity| {
                        entity.mutation_mode == crate::contract::MutationMode::Mutable
                    })
        }
        Operation::Tombstone => {
            service.mutations.is_some()
                && service
                    .registry
                    .entities()
                    .get(&route.entity_id)
                    .is_some_and(|entity| {
                        entity.mutation_mode == crate::contract::MutationMode::Mutable
                            && entity.tombstone
                    })
        }
        Operation::Revisions => service.revisions.is_some(),
        Operation::Snapshot => service.snapshots.is_some(),
    }
}

/// Why a profile or a task grant did not admit a request. The reason is the
/// offline preview's vocabulary and the check is the operator's. Neither
/// crosses the public HTTP concealment boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClaimRefusal {
    pub(crate) reason: &'static str,
    pub(crate) check: FailedCheck,
}

impl ClaimRefusal {
    const fn new(reason: &'static str, check: FailedCheck) -> Self {
        Self { reason, check }
    }
}

/// Shared by real HTTP admission and offline synthetic access previews.
/// Detailed reasons never cross the public HTTP concealment boundary.
pub(crate) fn authorize_profile_claims(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
) -> Result<Vec<VerifiedRowBoundary>, ClaimRefusal> {
    // A statement grant can never authorize the service in its own right.
    if profile.acting_for.is_some() {
        return Err(ClaimRefusal::new(
            FailedCheck::AccessProfile.as_str(),
            FailedCheck::AccessProfile,
        ));
    }
    check_record_profile_claims(profile, claims)
}

fn check_record_profile_claims(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
) -> Result<Vec<VerifiedRowBoundary>, ClaimRefusal> {
    if profile.acting_for.is_some()
        && (profile.actor_kind != Some(crate::contract::ActorKindSource::Service)
            || profile.requester_clients.is_empty())
    {
        return Err(ClaimRefusal::new(
            FailedCheck::AccessProfile.as_str(),
            FailedCheck::AccessProfile,
        ));
    }
    check_profile_claims(profile, claims).inspect_err(|refusal| {
        if refusal.check == FailedCheck::Scope {
            claims.declare_scope_refusal(&profile.required_scopes, Some(&profile.id));
        }
    })
}

fn check_profile_claims(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
) -> Result<Vec<VerifiedRowBoundary>, ClaimRefusal> {
    if Some(profile.principal_claim.as_str()) != claims.principal_claim()
        || claims.principal().is_none()
    {
        return Err(ClaimRefusal::new(
            "principal-missing-or-mismatched",
            FailedCheck::TokenClaims,
        ));
    }
    if !profile
        .required_scopes
        .iter()
        .all(|scope| claims.has_scope(scope))
    {
        return Err(ClaimRefusal::new(
            "required-scope-missing",
            FailedCheck::Scope,
        ));
    }
    if !profile.required_purposes.is_empty()
        && !claims
            .purpose()
            .is_some_and(|purpose| profile.required_purposes.contains(purpose))
    {
        return Err(ClaimRefusal::new(
            "purpose-missing-or-not-allowed",
            FailedCheck::Purpose,
        ));
    }
    if let Some(expected) = profile.actor_kind {
        let actual = claims.actor_kind().ok_or(ClaimRefusal::new(
            "actor-kind-missing",
            FailedCheck::ActorKind,
        ))?;
        let matches = matches!(
            (expected, actual),
            (
                crate::contract::ActorKindSource::Human,
                registry_platform_oidc::ActorKind::Human
            ) | (
                crate::contract::ActorKindSource::Agent,
                registry_platform_oidc::ActorKind::Agent
            ) | (
                crate::contract::ActorKindSource::Service,
                registry_platform_oidc::ActorKind::Service
            )
        );
        if !matches {
            return Err(ClaimRefusal::new(
                "actor-kind-mismatched",
                FailedCheck::ActorKind,
            ));
        }
    }
    // A delegated token acts for its principal; only a profile written for
    // agents may admit it, never one that accepts every kind.
    if claims.actor_subject().is_some()
        && profile.actor_kind != Some(crate::contract::ActorKindSource::Agent)
    {
        return Err(ClaimRefusal::new(
            "delegated_actor_requires_agent_profile",
            FailedCheck::Delegation,
        ));
    }
    if !profile.requester_clients.is_empty()
        && !claims
            .requester_client()
            .is_some_and(|client| profile.requester_clients.contains(client))
    {
        return Err(ClaimRefusal::new(
            "requester-client-missing-or-mismatched",
            FailedCheck::RequesterClient,
        ));
    }
    match (&profile.task_grant, claims.grant()) {
        (Some(_), None) => {
            return Err(ClaimRefusal::new(
                "task_grant_missing",
                FailedCheck::TaskGrantMissing,
            ))
        }
        (None, Some(_)) => {
            return Err(ClaimRefusal::new(
                "task_grant_profile_required",
                FailedCheck::TaskGrantScope,
            ))
        }
        (None, None)
            if profile.actor_kind == Some(crate::contract::ActorKindSource::Agent)
                && claims.actor_subject().is_none() =>
        {
            return Err(ClaimRefusal::new(
                "trusted_actor_missing",
                FailedCheck::Delegation,
            ));
        }
        _ => {}
    }
    verified_row_boundaries(profile, claims).ok_or(ClaimRefusal::new(
        "row-claim-missing-or-wrong-cardinality",
        FailedCheck::RowBoundary,
    ))
}

fn task_grant_binding(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
) -> Result<Option<crate::task_grant::TaskGrantBinding>, ClaimRefusal> {
    let Some(expected) = &profile.task_grant else {
        return Ok(None);
    };
    let grant = claims.grant().ok_or(ClaimRefusal::new(
        "task_grant_missing",
        FailedCheck::TaskGrantMissing,
    ))?;
    if !profile.required_purposes.contains(grant.purpose()) {
        return Err(ClaimRefusal::new(
            "task_grant_binding_mismatched",
            FailedCheck::TaskGrantBinding,
        ));
    }
    let actual = grant.bounds().breg_permissions().ok_or(ClaimRefusal::new(
        "task_grant_bounds_wrong_type",
        FailedCheck::TaskGrantScope,
    ))?;
    let actual = actual
        .iter()
        .map(|permission| {
            (
                permission.collection().to_owned(),
                permission
                    .operations()
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let expected_bounds = expected
        .permissions
        .iter()
        .map(|permission| {
            let operations = permission
                .operations
                .iter()
                .map(|operation| {
                    serde_json::to_value(operation)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                })
                .collect::<Option<BTreeSet<_>>>()?;
            Some((permission.collection.clone(), operations))
        })
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or(ClaimRefusal::new(
            "task_grant_bounds_invalid",
            FailedCheck::TaskGrantScope,
        ))?;
    // A verified token can compose independently scoped Proposal authority.
    // Record routes still use only this static profile's fields and operations.
    if !expected_bounds.iter().all(|(collection, operations)| {
        actual
            .get(collection)
            .is_some_and(|actual| operations.is_subset(actual))
    }) {
        return Err(ClaimRefusal::new(
            "task_grant_bounds_mismatched",
            FailedCheck::TaskGrantScope,
        ));
    }
    bind_task_grant(&expected.source_issuer, claims).map(Some)
}

/// Binds a verified task grant to the request it arrived with. Every route
/// that admits a task grant uses this: the grant must come from the
/// profile's source issuer, name the verified requester client, the request
/// principal and the request purpose, and its deadline must not have passed.
fn bind_task_grant(
    source_issuer: &str,
    claims: &VerifiedRequestClaims,
) -> Result<crate::task_grant::TaskGrantBinding, ClaimRefusal> {
    let grant = claims.grant().ok_or(ClaimRefusal::new(
        "task_grant_missing",
        FailedCheck::TaskGrantMissing,
    ))?;
    if grant.source_issuer() != source_issuer
        || Some(grant.client()) != claims.requester_client()
        || Some(grant.principal()) != claims.principal()
        || Some(grant.purpose()) != claims.purpose()
    {
        return Err(ClaimRefusal::new(
            "task_grant_binding_mismatched",
            FailedCheck::TaskGrantBinding,
        ));
    }
    let binding =
        crate::task_grant::TaskGrantBinding::from_verified(grant, claims.grant_subjects().clone())
            .map_err(|_| ClaimRefusal::new("task_grant_invalid", FailedCheck::TaskGrantClaims))?;
    if !binding.is_current() {
        return Err(ClaimRefusal::new(
            "task_grant_expired",
            FailedCheck::TaskGrantExpired,
        ));
    }
    Ok(binding)
}

fn verified_row_boundaries(
    profile: &AccessProfileSource,
    claims: &VerifiedRequestClaims,
) -> Option<Vec<VerifiedRowBoundary>> {
    verified_row_boundaries_from_sources(&profile.row_boundaries, claims)
}

fn verified_row_boundaries_from_sources(
    row_boundaries: &[RowBoundarySource],
    claims: &VerifiedRequestClaims,
) -> Option<Vec<VerifiedRowBoundary>> {
    row_boundaries
        .iter()
        .map(|boundary| {
            let values = match &boundary.operand {
                crate::contract::RowBoundaryOperand::Claim { claim } => {
                    claims.direct_claim(claim)?.values()
                }
                crate::contract::RowBoundaryOperand::Fixed { value } => {
                    BTreeSet::from([value.as_wire_value().into_owned()])
                }
            };
            let operator = match boundary.operator {
                BoundaryOperator::Equals if values.len() == 1 => RowBoundaryOperator::Equals,
                BoundaryOperator::Equals => return None,
                BoundaryOperator::In => RowBoundaryOperator::In,
            };
            Some(VerifiedRowBoundary::new(
                boundary.field.clone(),
                operator,
                values,
            ))
        })
        .collect()
}

async fn read_query(
    service: &HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    options: &QueryOptions,
    root_id: Option<&str>,
    representation: CursorRepresentation,
    adapter: CursorAdapter,
) -> Result<Option<CompiledReadQuery>, ReadQueryError> {
    let Some(kind) = route.query_kind else {
        return Ok(None);
    };
    let Some(operation) = query_operation_for_route(service, route, surface, kind) else {
        return Err(ReadQueryError::Invalid);
    };
    if (kind == CompiledQueryKind::Snapshot) != options.historical.is_some() {
        return Err(ReadQueryError::Invalid);
    }
    let scope = if let Some(historical) = &options.historical {
        if surface.read_path.is_some() || root_id.is_some() {
            return Err(ReadQueryError::Invalid);
        }
        if let Some(reference) = &historical.snapshot {
            crate::history_reference::SnapshotReference::parse(reference)
                .map_err(|_| ReadQueryError::InvalidAt("snapshot"))?;
        }
        CursorQueryScope::Snapshot {
            reference: historical.snapshot.clone(),
        }
    } else {
        cursor_scope(surface, root_id)?
    };
    let adapter_origin =
        cursor_adapter_origin(service, adapter).map_err(|_| ReadQueryError::Invalid)?;
    if let Some(token) = options.skiptoken() {
        let payload = service
            .cursors
            .open_after_authorization(token, now_unix_seconds(), |payload| {
                let bound_scope = if kind == CompiledQueryKind::Snapshot {
                    match &payload.query.scope {
                        CursorQueryScope::Snapshot {
                            reference: Some(reference),
                        } => {
                            crate::history_reference::SnapshotReference::parse(reference)
                                .map_err(|_| CursorError::Mismatch)?;
                            &payload.query.scope
                        }
                        _ => return Err(CursorError::Mismatch),
                    }
                } else {
                    &scope
                };
                if payload.binding.route_id != route.id
                    || payload.binding.query_operation_id != operation.id
                    || payload.binding.query_kind != kind
                    || payload.binding.selected_profile != surface.context.selected_profile()
                    || payload.binding.include_count != payload.query.include_count
                    || payload.binding.page_size != payload.query.page_size
                    || payload.binding.temporal_instant != payload.query.temporal_instant
                    || &payload.query.scope != bound_scope
                    || payload.binding.representation != representation
                    || payload.binding.adapter != adapter
                {
                    return Err(CursorError::Mismatch);
                }
                let fields = payload
                    .binding
                    .selected_fields
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let projection = read_projection_from_cursor(
                    surface.response_entity,
                    operation,
                    &fields,
                    &payload.query.projection,
                )
                .map_err(|_| CursorError::Mismatch)?;
                let filter = payload
                    .query
                    .filter
                    .as_ref()
                    .map(|filter| {
                        read_filter_expr_from_cursor(surface.response_entity, operation, filter)
                    })
                    .transpose()
                    .map_err(|_| CursorError::Mismatch)?;
                let order = payload
                    .query
                    .order
                    .as_ref()
                    .map(|order| {
                        read_order_clause_from_cursor(surface.response_entity, operation, order)
                    })
                    .transpose()
                    .map_err(|_| CursorError::Mismatch)?;
                let spatial = payload
                    .query
                    .spatial
                    .as_ref()
                    .map(|spatial| read_spatial_from_cursor(operation, spatial))
                    .transpose()
                    .map_err(|_| CursorError::Mismatch)?;
                validate_query_shape(
                    surface.response_entity,
                    operation,
                    filter.as_ref(),
                    spatial.as_ref(),
                    order.as_ref(),
                    payload.binding.page_size,
                )
                .map_err(|_| CursorError::Mismatch)?;
                cursor_binding(
                    service,
                    route,
                    surface,
                    operation,
                    CursorBindingQuery {
                        selected_fields: &fields,
                        projection: &projection,
                        filter: filter.as_ref(),
                        spatial: spatial.as_ref(),
                        order: order.as_ref(),
                        include_count: payload.binding.include_count,
                        page_size: payload.binding.page_size,
                        temporal_instant: payload.binding.temporal_instant.as_deref(),
                        scope: bound_scope,
                        representation,
                        adapter,
                        adapter_origin: adapter_origin.as_deref(),
                    },
                )
            })
            .map_err(|_| ReadQueryError::CursorInvalid)?;
        let fields = payload
            .binding
            .selected_fields
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        if fields.is_empty() || !fields.is_subset(&surface.readable_fields) {
            return Err(ReadQueryError::CursorInvalid);
        }
        let projection = read_projection_from_cursor(
            surface.response_entity,
            operation,
            &fields,
            &payload.query.projection,
        )?;
        let filter = payload
            .query
            .filter
            .as_ref()
            .map(|filter| read_filter_expr_from_cursor(surface.response_entity, operation, filter))
            .transpose()?;
        // A cursor only ever carries the filter its first page was admitted
        // with, so a cursor that no longer meets the grant is not one this
        // service issued for it.
        if !required_filters_satisfied(operation, filter.as_ref()) {
            return Err(ReadQueryError::CursorInvalid);
        }
        let order = payload
            .query
            .order
            .as_ref()
            .map(|order| read_order_clause_from_cursor(surface.response_entity, operation, order))
            .transpose()?;
        let spatial = payload
            .query
            .spatial
            .as_ref()
            .map(|spatial| read_spatial_from_cursor(operation, spatial))
            .transpose()?;
        return Ok(Some(CompiledReadQuery {
            route_id: route.id.clone(),
            query_operation_id: operation.id.clone(),
            kind,
            cursor_binding: payload.binding.clone(),
            cursor_query: payload.query.clone(),
            projection,
            filter,
            spatial,
            order,
            include_count: payload.binding.include_count,
            page_size: payload.binding.page_size,
            temporal_instant: payload.binding.temporal_instant,
            adapter: payload.binding.adapter,
            adapter_origin,
            continuation: Some(payload.continuation),
        }));
    }

    let query_options = options.query_options().ok_or(ReadQueryError::Invalid)?;
    let fields = match resolve_select(
        surface.response_entity,
        &surface.readable_fields,
        query_options.select.as_ref(),
    ) {
        Ok(Some(fields)) => fields,
        Ok(None) => operation.projection_fields.iter().cloned().collect(),
        // An unknown and a withheld field take this one branch.
        Err(()) => return Err(ReadQueryError::InvalidAt("$select")),
    };
    if fields.is_empty()
        || !fields.is_subset(&surface.readable_fields)
        || !fields
            .iter()
            .all(|field| operation.projection_fields.contains(field))
    {
        return Err(if query_options.select.is_some() {
            ReadQueryError::InvalidAt("$select")
        } else {
            ReadQueryError::Invalid
        });
    }
    let projection = projection_plan(surface.response_entity, &fields)?;
    let filter = first_page_filter_expr(
        surface.response_entity,
        operation,
        query_options.filter.as_ref(),
    )
    .map_err(|error| error.at("$filter"))?;
    if !required_filters_satisfied(operation, filter.as_ref()) {
        return Err(ReadQueryError::FilterRequired(
            operation.projected_required_filters(surface.response_entity),
        ));
    }
    let spatial = first_page_spatial_query(surface, operation, query_options.bbox.as_ref())
        .map_err(|error| error.at("bbox"))?;
    let order = match &query_options.orderby {
        Some(orderby) => {
            if orderby.direction != strict_query::OrderDirection::Asc {
                return Err(ReadQueryError::InvalidAt("$orderby"));
            }
            Some(
                resolve_order_clause(surface.response_entity, operation, orderby)
                    .map_err(|error| error.at("$orderby"))?,
            )
        }
        None => None,
    };
    let page_size = query_options
        .top
        .map(u16::try_from)
        .transpose()
        .map_err(|_| ReadQueryError::InvalidAt("limit"))?
        .unwrap_or(operation.max_page_size);
    let include_count = query_options.count.unwrap_or(false);
    if include_count && !operation.allow_count {
        return Err(ReadQueryError::InvalidAt("$count"));
    }
    validate_query_shape(
        surface.response_entity,
        operation,
        filter.as_ref(),
        spatial.as_ref(),
        order.as_ref(),
        page_size,
    )?;
    let temporal_instant =
        temporal_instant_for(&service.registry, kind, options, surface.response_entity)?;
    let binding = cursor_binding(
        service,
        route,
        surface,
        operation,
        CursorBindingQuery {
            selected_fields: &fields,
            projection: &projection,
            filter: filter.as_ref(),
            spatial: spatial.as_ref(),
            order: order.as_ref(),
            include_count,
            page_size,
            temporal_instant: temporal_instant.as_deref(),
            scope: &scope,
            representation,
            adapter,
            adapter_origin: adapter_origin.as_deref(),
        },
    )
    .map_err(|_| ReadQueryError::Invalid)?;
    let cursor_query = crate::cursor::CursorQuery {
        projection: projection.iter().map(cursor_projection_from_read).collect(),
        filter: filter.as_ref().map(cursor_filter_expr_from_read),
        spatial: spatial.as_ref().map(cursor_spatial_from_read),
        order: order.as_ref().map(cursor_order_from_read),
        include_count,
        page_size,
        temporal_instant: temporal_instant.clone(),
        scope,
        included_actions: Vec::new(),
    };
    Ok(Some(CompiledReadQuery {
        route_id: route.id.clone(),
        query_operation_id: operation.id.clone(),
        kind,
        cursor_binding: binding,
        cursor_query,
        projection,
        filter,
        spatial,
        order,
        include_count,
        page_size,
        temporal_instant,
        adapter,
        adapter_origin,
        continuation: None,
    }))
}

/// Whether the top-level conjunction pins one required field set with `eq`
/// terms that meet its length bound. Look through groups but not `or` or `not`.
fn required_filters_satisfied(
    operation: &CompiledQueryOperation,
    filter: Option<&ReadFilterExpr>,
) -> bool {
    if operation.required_filters.is_empty() {
        return true;
    }
    let mut pinned = BTreeMap::new();
    if let Some(filter) = filter {
        collect_pinned_lengths(filter, &mut pinned);
    }
    operation.required_filters.iter().any(|alternative| {
        let minimum = alternative.minimum_length().unwrap_or_default() as usize;
        alternative.fields().iter().all(|field| {
            pinned
                .get(field.as_str())
                .is_some_and(|length| *length >= minimum)
        })
    })
}

fn collect_pinned_lengths<'a>(expr: &'a ReadFilterExpr, pinned: &mut BTreeMap<&'a str, usize>) {
    match expr {
        ReadFilterExpr::Binary {
            op: ReadLogicalOp::And,
            left,
            right,
        } => {
            collect_pinned_lengths(left, pinned);
            collect_pinned_lengths(right, pinned);
        }
        ReadFilterExpr::Group(inner) => collect_pinned_lengths(inner, pinned),
        ReadFilterExpr::Predicate(predicate) if predicate.operator == ReadFilterOperator::Eq => {
            if let [value] = predicate.values.as_slice() {
                let length = value.chars().count();
                pinned
                    .entry(predicate.field_id.as_str())
                    .and_modify(|previous| *previous = (*previous).min(length))
                    .or_insert(length);
            }
        }
        ReadFilterExpr::Binary { .. } | ReadFilterExpr::Not(_) | ReadFilterExpr::Predicate(_) => {}
    }
}

fn query_operation_for_route<'a>(
    service: &'a HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    kind: CompiledQueryKind,
) -> Option<&'a CompiledQueryOperation> {
    service
        .registry
        .queries()
        .operations
        .iter()
        .find(|operation| {
            operation.route_id == route.id
                && operation.entity_id == surface.response_entity.id
                && operation.profile_id == surface.context.selected_profile()
                && operation.kind == kind
        })
}

fn lookup_query_operation_for_selector<'a>(
    service: &'a HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    selector_id: &str,
) -> Option<&'a CompiledQueryOperation> {
    let selector = surface.entity.selector_profiles.get(selector_id)?;
    service
        .registry
        .queries()
        .operations
        .iter()
        .find(|operation| {
            operation.route_id == route.id
                && operation.entity_id == surface.entity.id
                && operation.profile_id == surface.context.selected_profile()
                && operation.kind == CompiledQueryKind::List
                && operation.read_path.is_none()
                && operation.selector_fields == selector.fields
        })
}

fn cursor_scope(
    surface: &AuthorizedSurface<'_>,
    root_id: Option<&str>,
) -> Result<CursorQueryScope, ReadQueryError> {
    match surface.read_path {
        Some(read_path) => {
            let root_id = root_id.ok_or(ReadQueryError::Invalid)?;
            if !valid_canonical_record_uuid(root_id) {
                return Err(ReadQueryError::Invalid);
            }
            Ok(CursorQueryScope::Relationship {
                path_id: read_path.id.clone(),
                root_id: root_id.to_owned(),
            })
        }
        None => Ok(CursorQueryScope::Collection {}),
    }
}

fn resolve_select(
    entity: &CompiledEntity,
    readable_fields: &BTreeSet<String>,
    select: Option<&strict_query::SelectClause>,
) -> Result<Option<BTreeSet<String>>, ()> {
    let Some(select) = select else {
        return Ok(None);
    };
    let mut fields = BTreeSet::new();
    for field in select.fields() {
        let field_id = resolve_data_field_id(entity, field.as_str()).ok_or(())?;
        if !readable_fields.contains(field_id) {
            return Err(());
        }
        fields.insert(field_id.to_owned());
    }
    if fields.is_empty() {
        Ok(None)
    } else {
        Ok(Some(fields))
    }
}

fn resolve_data_field_id<'a>(entity: &'a CompiledEntity, api_name: &str) -> Option<&'a str> {
    entity
        .stored_fields
        .iter()
        .map(|field| &field.logical)
        .chain(entity.derived_fields.values().map(|field| &field.logical))
        .find(|field| field.api_name == api_name)
        .map(|field| field.id.as_str())
}

fn projection_plan(
    entity: &CompiledEntity,
    selected_fields: &BTreeSet<String>,
) -> Result<Vec<ReadProjectionField>, ReadQueryError> {
    selected_fields
        .iter()
        .map(|field_id| {
            let field_type = data_field_type(entity, field_id).ok_or(ReadQueryError::Invalid)?;
            Ok(ReadProjectionField {
                field_id: field_id.clone(),
                field_type: field_type.clone(),
            })
        })
        .collect()
}

fn data_field_type<'a>(entity: &'a CompiledEntity, field_id: &str) -> Option<&'a FieldTypeSource> {
    entity
        .fields
        .get(field_id)
        .map(|field| &field.field_type)
        .or_else(|| {
            entity
                .derived_fields
                .get(field_id)
                .map(|field| &field.logical.field_type)
        })
}

fn resolve_query_field_id(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    api_name: &str,
) -> Option<String> {
    if let Some(field_id) = resolve_data_field_id(entity, api_name) {
        if operation
            .filter_fields
            .iter()
            .any(|field| field.field == field_id)
            || operation
                .sort_fields
                .iter()
                .any(|field| field.field == field_id)
        {
            return Some(field_id.to_owned());
        }
    }
    None
}

fn query_field_type(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    field_id: &str,
) -> Option<FieldTypeSource> {
    if operation
        .projection_fields
        .iter()
        .any(|field| field == field_id)
        || operation
            .filter_fields
            .iter()
            .any(|field| field.field == field_id)
        || operation
            .sort_fields
            .iter()
            .any(|field| field.field == field_id)
    {
        data_field_type(entity, field_id).cloned()
    } else {
        None
    }
}

fn first_page_filter_expr(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: Option<&strict_query::FilterExpr>,
) -> Result<Option<ReadFilterExpr>, ReadQueryError> {
    filter
        .map(|filter| read_filter_expr(entity, operation, filter))
        .transpose()
}

fn first_page_spatial_query(
    surface: &AuthorizedSurface<'_>,
    operation: &CompiledQueryOperation,
    bbox: Option<&strict_query::BboxClause>,
) -> Result<Option<ReadSpatialQuery>, ReadQueryError> {
    let Some(bbox) = bbox else {
        return Ok(None);
    };
    if surface.read_path.is_some() || operation.kind != CompiledQueryKind::List {
        return Err(ReadQueryError::Invalid);
    }
    let capability = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
        .ok_or(ReadQueryError::Invalid)?;
    if !surface.readable_fields.contains(&capability.geometry_field) {
        return Err(ReadQueryError::Invalid);
    }
    let Some(geojson) = surface.response_entity.geojson.as_ref() else {
        return Err(ReadQueryError::Invalid);
    };
    if geojson.geometry_field != capability.geometry_field {
        return Err(ReadQueryError::Invalid);
    }
    if !data_field_type(surface.response_entity, &capability.geometry_field)
        .is_some_and(FieldTypeSource::is_crs84_geometry)
    {
        return Err(ReadQueryError::Invalid);
    }
    let maximum_longitude_span =
        maximum_span_text(&capability.maximum_longitude_span_degrees, "360")?;
    let maximum_latitude_span =
        maximum_span_text(&capability.maximum_latitude_span_degrees, "180")?;
    if !decimal_difference_within(bbox.east(), bbox.west(), &maximum_longitude_span)?
        || !decimal_difference_within(bbox.north(), bbox.south(), &maximum_latitude_span)?
    {
        return Err(ReadQueryError::Invalid);
    }
    Ok(Some(ReadSpatialQuery {
        bbox: ReadBboxQuery {
            geometry_field: capability.geometry_field.clone(),
            west: bbox.west().to_owned(),
            south: bbox.south().to_owned(),
            east: bbox.east().to_owned(),
            north: bbox.north().to_owned(),
            maximum_longitude_span_degrees: maximum_longitude_span,
            maximum_latitude_span_degrees: maximum_latitude_span,
        },
    }))
}

fn read_spatial_from_cursor(
    operation: &CompiledQueryOperation,
    spatial: &CursorSpatialQuery,
) -> Result<ReadSpatialQuery, ReadQueryError> {
    let capability = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
        .ok_or(ReadQueryError::Invalid)?;
    let maximum_longitude_span =
        maximum_span_text(&capability.maximum_longitude_span_degrees, "360")?;
    let maximum_latitude_span =
        maximum_span_text(&capability.maximum_latitude_span_degrees, "180")?;
    if spatial.bbox.geometry_field != capability.geometry_field
        || spatial.bbox.maximum_longitude_span_degrees != maximum_longitude_span
        || spatial.bbox.maximum_latitude_span_degrees != maximum_latitude_span
    {
        return Err(ReadQueryError::Invalid);
    }
    Ok(ReadSpatialQuery {
        bbox: ReadBboxQuery {
            geometry_field: spatial.bbox.geometry_field.clone(),
            west: spatial.bbox.west.clone(),
            south: spatial.bbox.south.clone(),
            east: spatial.bbox.east.clone(),
            north: spatial.bbox.north.clone(),
            maximum_longitude_span_degrees: spatial.bbox.maximum_longitude_span_degrees.clone(),
            maximum_latitude_span_degrees: spatial.bbox.maximum_latitude_span_degrees.clone(),
        },
    })
}

fn maximum_span_text(value: &serde_json::Number, upper: &str) -> Result<String, ReadQueryError> {
    strict_query::canonical_positive_decimal_within(&value.to_string(), upper)
        .map_err(|_| ReadQueryError::Invalid)
}

fn decimal_difference_within(
    upper: &str,
    lower: &str,
    maximum: &str,
) -> Result<bool, ReadQueryError> {
    strict_query::decimal_difference_within(upper, lower, maximum)
        .map_err(|_| ReadQueryError::Invalid)
}

/// Use the record query's typed conversion for a reviewed statistical
/// population predicate. The count grant supplies the same fields and operators.
pub(crate) fn compile_statistics_population(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    population: &registry_platform_predicate::PredicateExpr,
) -> Result<Option<ReadFilterExpr>, ReadServiceError> {
    predicate_expr_to_read_filter(entity, operation, population)
        .map(Some)
        .map_err(|_| ReadServiceError::Unavailable)
}

fn predicate_expr_to_read_filter(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    expr: &registry_platform_predicate::PredicateExpr,
) -> Result<ReadFilterExpr, ReadQueryError> {
    use registry_platform_predicate::{FieldOperator, Operand, PredicateExpr, ScalarValue};
    match expr {
        PredicateExpr::AllOf(items) | PredicateExpr::AnyOf(items) => {
            let op = if matches!(expr, PredicateExpr::AllOf(_)) {
                ReadLogicalOp::And
            } else {
                ReadLogicalOp::Or
            };
            let mut iter = items.iter();
            let first = iter.next().ok_or(ReadQueryError::Invalid)?;
            let mut acc = predicate_expr_to_read_filter(entity, operation, first)?;
            for item in iter {
                let rhs = predicate_expr_to_read_filter(entity, operation, item)?;
                acc = ReadFilterExpr::Binary {
                    op,
                    left: Box::new(acc),
                    right: Box::new(rhs),
                };
            }
            Ok(acc)
        }
        PredicateExpr::Not(inner) => Ok(ReadFilterExpr::Not(Box::new(
            predicate_expr_to_read_filter(entity, operation, inner)?,
        ))),
        PredicateExpr::Test(test) => {
            let field_id = test.subject.clone();
            let field_type =
                query_field_type(entity, operation, &field_id).ok_or(ReadQueryError::Invalid)?;
            let capability = operation
                .filter_fields
                .iter()
                .find(|candidate| candidate.field == field_id)
                .ok_or(ReadQueryError::Invalid)?;
            let scalar_text = |s: &ScalarValue| match s {
                ScalarValue::Boolean(b) => b.to_string(),
                ScalarValue::Integer(n) => n.to_string(),
                ScalarValue::String(s) => s.clone(),
            };
            let operand_text = |o: &Operand| match o {
                Operand::Literal(s) => Ok(scalar_text(s)),
                _ => Err(ReadQueryError::Invalid),
            };
            let (operator, values) = match &test.operator {
                FieldOperator::IsNull(true) => {
                    (ReadFilterOperator::IsNull, vec!["true".to_owned()])
                }
                FieldOperator::IsNull(false) => {
                    (ReadFilterOperator::IsNotNull, vec!["true".to_owned()])
                }
                FieldOperator::Equals(o) => (ReadFilterOperator::Eq, vec![operand_text(o)?]),
                FieldOperator::AtLeast(o) => (ReadFilterOperator::Ge, vec![operand_text(o)?]),
                FieldOperator::AtMost(o) => (ReadFilterOperator::Le, vec![operand_text(o)?]),
                FieldOperator::LessThan(o) => (ReadFilterOperator::Lt, vec![operand_text(o)?]),
                FieldOperator::GreaterThan(o) => (ReadFilterOperator::Gt, vec![operand_text(o)?]),
                FieldOperator::In(vals) => (
                    ReadFilterOperator::In,
                    vals.iter().map(scalar_text).collect(),
                ),
                FieldOperator::StartsWith(p) => (ReadFilterOperator::StartsWith, vec![p.clone()]),
                FieldOperator::Contains(n) => (ReadFilterOperator::Contains, vec![n.clone()]),
                FieldOperator::Within(_) => return Err(ReadQueryError::Invalid),
            };
            if !capability
                .operators
                .contains(&operator.compiled_capability())
            {
                return Err(ReadQueryError::Invalid);
            }
            Ok(ReadFilterExpr::Predicate(ReadFilterPredicate {
                field_id,
                field_type,
                operator,
                values,
            }))
        }
    }
}

fn read_filter_expr(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: &strict_query::FilterExpr,
) -> Result<ReadFilterExpr, ReadQueryError> {
    match filter {
        strict_query::FilterExpr::Binary { op, left, right } => Ok(ReadFilterExpr::Binary {
            op: match op {
                strict_query::LogicalOp::And => ReadLogicalOp::And,
                strict_query::LogicalOp::Or => ReadLogicalOp::Or,
            },
            left: Box::new(read_filter_expr(entity, operation, left)?),
            right: Box::new(read_filter_expr(entity, operation, right)?),
        }),
        strict_query::FilterExpr::Not(expr) => Ok(ReadFilterExpr::Not(Box::new(read_filter_expr(
            entity, operation, expr,
        )?))),
        strict_query::FilterExpr::Group(expr) => Ok(ReadFilterExpr::Group(Box::new(
            read_filter_expr(entity, operation, expr)?,
        ))),
        strict_query::FilterExpr::Predicate(predicate) => Ok(ReadFilterExpr::Predicate(
            read_filter_predicate(entity, operation, predicate)?,
        )),
    }
}

fn read_filter_predicate(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    predicate: &strict_query::FilterPredicate,
) -> Result<ReadFilterPredicate, ReadQueryError> {
    let (api_field, operator, literals) = match predicate {
        strict_query::FilterPredicate::Compare { field, op, literal } => match (op, literal) {
            (strict_query::ComparisonOp::Eq, strict_query::Literal::Null) => {
                (field.as_str(), ReadFilterOperator::IsNull, Vec::new())
            }
            (strict_query::ComparisonOp::Ne, strict_query::Literal::Null) => {
                (field.as_str(), ReadFilterOperator::IsNotNull, Vec::new())
            }
            (strict_query::ComparisonOp::Eq, literal) => {
                (field.as_str(), ReadFilterOperator::Eq, vec![literal])
            }
            (strict_query::ComparisonOp::Ne, literal) => {
                (field.as_str(), ReadFilterOperator::Ne, vec![literal])
            }
            (strict_query::ComparisonOp::Lt, literal) => {
                (field.as_str(), ReadFilterOperator::Lt, vec![literal])
            }
            (strict_query::ComparisonOp::Le, literal) => {
                (field.as_str(), ReadFilterOperator::Le, vec![literal])
            }
            (strict_query::ComparisonOp::Gt, literal) => {
                (field.as_str(), ReadFilterOperator::Gt, vec![literal])
            }
            (strict_query::ComparisonOp::Ge, literal) => {
                (field.as_str(), ReadFilterOperator::Ge, vec![literal])
            }
        },
        strict_query::FilterPredicate::In { field, values } => (
            field.as_str(),
            ReadFilterOperator::In,
            values.iter().collect::<Vec<_>>(),
        ),
        strict_query::FilterPredicate::Function {
            function,
            field,
            literal,
        } => {
            let operator = match function {
                strict_query::StringFunction::StartsWith => ReadFilterOperator::StartsWith,
                strict_query::StringFunction::Contains => ReadFilterOperator::Contains,
                strict_query::StringFunction::Within => ReadFilterOperator::Within,
            };
            (field.as_str(), operator, vec![literal])
        }
    };
    let field_id =
        resolve_query_field_id(entity, operation, api_field).ok_or(ReadQueryError::Invalid)?;
    let field_type =
        query_field_type(entity, operation, &field_id).ok_or(ReadQueryError::Invalid)?;
    let capability = operation
        .filter_fields
        .iter()
        .find(|candidate| candidate.field == field_id)
        .ok_or(ReadQueryError::Invalid)?;
    if !capability
        .operators
        .contains(&operator.compiled_capability())
    {
        return Err(ReadQueryError::Invalid);
    }
    let mut values = if matches!(
        operator,
        ReadFilterOperator::IsNull | ReadFilterOperator::IsNotNull
    ) {
        vec!["true".to_owned()]
    } else {
        literals
            .into_iter()
            .map(|literal| literal_to_filter_value(literal, &field_type, operator))
            .collect::<Result<Vec<_>, _>>()?
    };
    if operator == ReadFilterOperator::In {
        let unique = values.iter().collect::<BTreeSet<_>>();
        if values.is_empty() || values.len() > MAX_IN_VALUES || unique.len() != values.len() {
            return Err(ReadQueryError::Invalid);
        }
        values.sort();
    }
    Ok(ReadFilterPredicate {
        field_id,
        field_type,
        operator,
        values,
    })
}

fn literal_to_field_value(
    literal: &strict_query::Literal,
    field_type: &FieldTypeSource,
) -> Result<String, ReadQueryError> {
    let value = match literal {
        strict_query::Literal::String(value)
        | strict_query::Literal::Integer(value)
        | strict_query::Literal::Decimal(value) => value.clone(),
        strict_query::Literal::Boolean(value) => value.to_string(),
        strict_query::Literal::Null => return Err(ReadQueryError::Invalid),
    };
    crate::postgres::validate_field_value(&value, field_type)
        .map_err(|_| ReadQueryError::Invalid)?;
    Ok(value)
}

fn literal_to_filter_value(
    literal: &strict_query::Literal,
    field_type: &FieldTypeSource,
    operator: ReadFilterOperator,
) -> Result<String, ReadQueryError> {
    if matches!(
        operator,
        ReadFilterOperator::StartsWith | ReadFilterOperator::Contains
    ) {
        let strict_query::Literal::String(value) = literal else {
            return Err(ReadQueryError::Invalid);
        };
        return valid_text_search_term(value, field_type)
            .then(|| value.clone())
            .ok_or(ReadQueryError::Invalid);
    }
    literal_to_field_value(literal, field_type)
}

fn resolve_order_clause(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    orderby: &strict_query::OrderByClause,
) -> Result<ReadOrderClause, ReadQueryError> {
    read_order_clause(entity, operation, Some(orderby.field.as_str()))?
        .ok_or(ReadQueryError::Invalid)
}

fn read_order_clause(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    api_or_field: Option<&str>,
) -> Result<Option<ReadOrderClause>, ReadQueryError> {
    let Some(api_or_field) = api_or_field else {
        return Ok(None);
    };
    let field_id =
        resolve_query_field_id(entity, operation, api_or_field).ok_or(ReadQueryError::Invalid)?;
    let field_type =
        query_field_type(entity, operation, &field_id).ok_or(ReadQueryError::Invalid)?;
    let sortable = operation.sort_fields.iter().any(|candidate| {
        candidate.field == field_id
            && candidate
                .directions
                .contains(&CompiledQuerySortDirection::Asc)
    });
    if !sortable {
        return Err(ReadQueryError::Invalid);
    }
    Ok(Some(ReadOrderClause {
        field_id,
        field_type,
        direction: CompiledQuerySortDirection::Asc,
    }))
}

fn validate_query_shape(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: Option<&ReadFilterExpr>,
    spatial: Option<&ReadSpatialQuery>,
    order: Option<&ReadOrderClause>,
    page_size: u16,
) -> Result<(), ReadQueryError> {
    if page_size == 0 || page_size > operation.max_page_size {
        return Err(ReadQueryError::InvalidAt("limit"));
    }
    let mut stats = QueryShapeStats::default();
    if let Some(filter) = filter {
        validate_filter_shape(entity, operation, filter, &mut stats)
            .map_err(|error| error.at("$filter"))?;
        if stats.predicates > MAX_FILTER_CLAUSES || stats.in_values > MAX_IN_VALUES {
            return Err(ReadQueryError::InvalidAt("$filter"));
        }
    }
    if let Some(spatial) = spatial {
        validate_spatial_shape(entity, operation, spatial).map_err(|error| error.at("bbox"))?;
    }
    if let Some(order) = order {
        let sortable = operation.sort_fields.iter().any(|field| {
            field.field == order.field_id
                && field.directions.contains(&CompiledQuerySortDirection::Asc)
        });
        if !sortable
            || operation.stable_tie_breaker != "record_id"
            || order.direction != CompiledQuerySortDirection::Asc
            || query_field_type(entity, operation, &order.field_id)
                != Some(order.field_type.clone())
        {
            return Err(ReadQueryError::InvalidAt("$orderby"));
        }
    }
    Ok(())
}

fn validate_spatial_shape(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    spatial: &ReadSpatialQuery,
) -> Result<(), ReadQueryError> {
    let capability = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
        .ok_or(ReadQueryError::Invalid)?;
    let maximum_longitude_span =
        maximum_span_text(&capability.maximum_longitude_span_degrees, "360")?;
    let maximum_latitude_span =
        maximum_span_text(&capability.maximum_latitude_span_degrees, "180")?;
    if spatial.bbox.geometry_field != capability.geometry_field
        || spatial.bbox.maximum_longitude_span_degrees != maximum_longitude_span
        || spatial.bbox.maximum_latitude_span_degrees != maximum_latitude_span
        || !data_field_type(entity, &spatial.bbox.geometry_field)
            .is_some_and(FieldTypeSource::is_crs84_geometry)
    {
        return Err(ReadQueryError::Invalid);
    }
    let parsed = strict_query::parse_read_query([(
        "bbox",
        format!(
            "{},{},{},{}",
            spatial.bbox.west, spatial.bbox.south, spatial.bbox.east, spatial.bbox.north
        ),
    )])
    .map_err(|_| ReadQueryError::Invalid)?;
    let strict_query::ParsedReadQueryMode::Query(options) = parsed.mode else {
        return Err(ReadQueryError::Invalid);
    };
    let bbox = options.bbox.ok_or(ReadQueryError::Invalid)?;
    if !decimal_difference_within(bbox.east(), bbox.west(), &maximum_longitude_span)?
        || !decimal_difference_within(bbox.north(), bbox.south(), &maximum_latitude_span)?
    {
        return Err(ReadQueryError::Invalid);
    }
    Ok(())
}

#[derive(Default)]
struct QueryShapeStats {
    predicates: usize,
    in_values: usize,
}

fn validate_filter_shape(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: &ReadFilterExpr,
    stats: &mut QueryShapeStats,
) -> Result<(), ReadQueryError> {
    match filter {
        ReadFilterExpr::Binary { left, right, .. } => {
            validate_filter_shape(entity, operation, left, stats)?;
            validate_filter_shape(entity, operation, right, stats)
        }
        ReadFilterExpr::Not(expr) | ReadFilterExpr::Group(expr) => {
            validate_filter_shape(entity, operation, expr, stats)
        }
        ReadFilterExpr::Predicate(predicate) => {
            stats.predicates = stats
                .predicates
                .checked_add(1)
                .ok_or(ReadQueryError::Invalid)?;
            let field_type = query_field_type(entity, operation, &predicate.field_id)
                .ok_or(ReadQueryError::Invalid)?;
            let capability = operation
                .filter_fields
                .iter()
                .find(|field| field.field == predicate.field_id)
                .ok_or(ReadQueryError::Invalid)?;
            if field_type != predicate.field_type
                || !capability
                    .operators
                    .contains(&predicate.operator.compiled_capability())
            {
                return Err(ReadQueryError::Invalid);
            }
            match predicate.operator {
                ReadFilterOperator::Eq
                | ReadFilterOperator::Ne
                | ReadFilterOperator::Lt
                | ReadFilterOperator::Le
                | ReadFilterOperator::Gt
                | ReadFilterOperator::Ge
                | ReadFilterOperator::Within => {
                    if predicate.values.len() != 1 {
                        return Err(ReadQueryError::Invalid);
                    }
                    crate::postgres::validate_field_value(&predicate.values[0], &field_type)
                        .map_err(|_| ReadQueryError::Invalid)?;
                }
                ReadFilterOperator::StartsWith | ReadFilterOperator::Contains => {
                    if predicate.values.len() != 1
                        || !valid_text_search_term(&predicate.values[0], &field_type)
                    {
                        return Err(ReadQueryError::Invalid);
                    }
                }
                ReadFilterOperator::In => {
                    if predicate.values.is_empty()
                        || predicate
                            .values
                            .windows(2)
                            .any(|window| window[0] >= window[1])
                    {
                        return Err(ReadQueryError::Invalid);
                    }
                    stats.in_values = stats
                        .in_values
                        .checked_add(predicate.values.len())
                        .ok_or(ReadQueryError::Invalid)?;
                    for value in &predicate.values {
                        crate::postgres::validate_field_value(value, &field_type)
                            .map_err(|_| ReadQueryError::Invalid)?;
                    }
                }
                ReadFilterOperator::IsNull | ReadFilterOperator::IsNotNull => {
                    if predicate.values.as_slice() != ["true"] {
                        return Err(ReadQueryError::Invalid);
                    }
                }
            }
            Ok(())
        }
    }
}

fn temporal_instant_for(
    registry: &CompiledRegistry,
    kind: CompiledQueryKind,
    options: &QueryOptions,
    entity: &CompiledEntity,
) -> Result<Option<String>, ReadQueryError> {
    match kind {
        CompiledQueryKind::List => {
            if options.parsed.as_of.is_some() {
                return Err(ReadQueryError::InvalidAt("asOf"));
            }
            Ok(None)
        }
        CompiledQueryKind::Current => {
            if options.parsed.as_of.is_some() {
                return Err(ReadQueryError::InvalidAt("asOf"));
            }
            current_temporal_instant(registry, entity, OffsetDateTime::now_utc()).map(Some)
        }
        CompiledQueryKind::AsOf => {
            let value = options
                .parsed
                .as_of
                .as_deref()
                .ok_or(ReadQueryError::InvalidAt("asOf"))?;
            normalize_history_valid_at(entity, value)
                .map(Some)
                .map_err(|_| ReadQueryError::InvalidAt("asOf"))
        }
        CompiledQueryKind::Snapshot => options
            .historical
            .as_ref()
            .ok_or(ReadQueryError::Invalid)?
            .valid_at
            .as_deref()
            .map(|value| {
                normalize_history_valid_at(entity, value)
                    .map_err(|_| ReadQueryError::InvalidAt("validAt"))
            })
            .transpose(),
    }
}

/// The `:current` read's `asOf` at `now`: the registry's local date on a
/// date interval, and the instant itself on a timestamp interval.
fn current_temporal_instant(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    now: OffsetDateTime,
) -> Result<String, ReadQueryError> {
    let temporal = entity.temporal.as_ref().ok_or(ReadQueryError::Invalid)?;
    let start = entity
        .fields
        .get(&temporal.start_field)
        .ok_or(ReadQueryError::Invalid)?;
    match start.field_type {
        FieldTypeSource::Date => registry
            .local_date_at(now)
            .map(|date| date.format("%Y-%m-%d").to_string())
            .map_err(|_| ReadQueryError::Invalid),
        _ => now.format(&Rfc3339).map_err(|_| ReadQueryError::Invalid),
    }
}

/// Date and timestamp histories have distinct input types. There is no clock
/// default, date truncation, local-time inference, or offset conversion.
pub(crate) fn normalize_history_valid_at(
    entity: &CompiledEntity,
    value: &str,
) -> Result<String, ()> {
    let temporal = entity.temporal.as_ref().ok_or(())?;
    let field = entity.fields.get(&temporal.start_field).ok_or(())?;
    match &field.field_type {
        FieldTypeSource::Date => {
            if value.len() != 10 {
                return Err(());
            }
            let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
                .map_err(|_| ())?;
            let parsed = time::Date::parse(value, &format).map_err(|_| ())?;
            let normalized = parsed.format(&format).map_err(|_| ())?;
            if normalized != value {
                return Err(());
            }
            Ok(normalized)
        }
        FieldTypeSource::Timestamp => {
            let parsed = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| ())?;
            if parsed.offset() != time::UtcOffset::UTC {
                return Err(());
            }
            parsed.format(&Rfc3339).map_err(|_| ())
        }
        _ => Err(()),
    }
}

fn cursor_binding(
    service: &HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    operation: &CompiledQueryOperation,
    query: CursorBindingQuery<'_>,
) -> Result<CursorBinding, CursorError> {
    let selected_fields_vec = query.selected_fields.iter().cloned().collect::<Vec<_>>();
    let references = crate::query_binding::references(
        &service.cursors,
        &route.id,
        operation,
        &surface.context,
        query,
    )?;
    Ok(CursorBinding {
        package_revision: service.identity.package_revision.clone(),
        schema_fingerprint: service.identity.schema_fingerprint.clone(),
        registry_revision: service.registry.revision().to_owned(),
        route_id: route.id.clone(),
        query_operation_id: operation.id.clone(),
        query_kind: operation.kind,
        selected_profile: surface.context.selected_profile().to_owned(),
        principal_reference: references.principal,
        purpose_reference: references.purpose,
        acting_for_reference: references.acting_for,
        row_boundary_reference: references.row_boundary,
        projection_reference: references.projection,
        query_reference: references.query,
        sort_reference: references.sort,
        scope_reference: references.scope,
        spatial_reference: references.spatial,
        representation: query.representation,
        adapter: query.adapter,
        page_size: query.page_size,
        include_count: query.include_count,
        temporal_instant: query.temporal_instant.map(str::to_owned),
        selected_fields: selected_fields_vec,
    })
}

fn cursor_adapter_origin(
    service: &HttpService,
    adapter: CursorAdapter,
) -> Result<Option<String>, CursorError> {
    match adapter {
        CursorAdapter::Native => Ok(None),
        CursorAdapter::Gis => service
            .public_origin
            .as_ref()
            .map(|origin| origin.as_str().to_owned())
            .map(Some)
            .ok_or(CursorError::Mismatch),
    }
}

fn cursor_spatial_from_read(spatial: &ReadSpatialQuery) -> CursorSpatialQuery {
    CursorSpatialQuery {
        bbox: CursorBboxQuery {
            geometry_field: spatial.bbox.geometry_field.clone(),
            west: spatial.bbox.west.clone(),
            south: spatial.bbox.south.clone(),
            east: spatial.bbox.east.clone(),
            north: spatial.bbox.north.clone(),
            maximum_longitude_span_degrees: spatial.bbox.maximum_longitude_span_degrees.clone(),
            maximum_latitude_span_degrees: spatial.bbox.maximum_latitude_span_degrees.clone(),
        },
    }
}

fn cursor_projection_from_read(field: &ReadProjectionField) -> CursorProjectionField {
    CursorProjectionField {
        field_id: field.field_id.clone(),
        field_type: field.field_type.clone(),
    }
}

fn cursor_order_from_read(order: &ReadOrderClause) -> CursorOrderClause {
    CursorOrderClause {
        field_id: order.field_id.clone(),
        field_type: order.field_type.clone(),
        direction: order.direction,
    }
}

fn cursor_filter_expr_from_read(filter: &ReadFilterExpr) -> CursorFilterExpr {
    match filter {
        ReadFilterExpr::Binary { op, left, right } => CursorFilterExpr::Binary {
            op: match op {
                ReadLogicalOp::And => CursorLogicalOp::And,
                ReadLogicalOp::Or => CursorLogicalOp::Or,
            },
            left: Box::new(cursor_filter_expr_from_read(left)),
            right: Box::new(cursor_filter_expr_from_read(right)),
        },
        ReadFilterExpr::Not(expr) => CursorFilterExpr::Not {
            expr: Box::new(cursor_filter_expr_from_read(expr)),
        },
        ReadFilterExpr::Group(expr) => CursorFilterExpr::Group {
            expr: Box::new(cursor_filter_expr_from_read(expr)),
        },
        ReadFilterExpr::Predicate(predicate) => CursorFilterExpr::Predicate {
            predicate: CursorFilterPredicate {
                field_id: predicate.field_id.clone(),
                field_type: predicate.field_type.clone(),
                operator: cursor_operator_from_read(predicate.operator),
                values: predicate.values.clone(),
            },
        },
    }
}

fn read_projection_from_cursor(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    selected_fields: &BTreeSet<String>,
    projection: &[CursorProjectionField],
) -> Result<Vec<ReadProjectionField>, ReadQueryError> {
    if projection.len() != selected_fields.len() {
        return Err(ReadQueryError::CursorInvalid);
    }
    let expected = projection_plan(entity, selected_fields)?;
    let actual = projection
        .iter()
        .map(|field| {
            if !operation.projection_fields.contains(&field.field_id) {
                return Err(ReadQueryError::CursorInvalid);
            }
            Ok(ReadProjectionField {
                field_id: field.field_id.clone(),
                field_type: field.field_type.clone(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if actual != expected {
        return Err(ReadQueryError::CursorInvalid);
    }
    Ok(actual)
}

fn read_order_clause_from_cursor(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    order: &CursorOrderClause,
) -> Result<ReadOrderClause, ReadQueryError> {
    let field_type = query_field_type(entity, operation, &order.field_id)
        .ok_or(ReadQueryError::CursorInvalid)?;
    let sortable = operation.sort_fields.iter().any(|candidate| {
        candidate.field == order.field_id
            && candidate
                .directions
                .contains(&CompiledQuerySortDirection::Asc)
    });
    if !sortable
        || field_type != order.field_type
        || order.direction != CompiledQuerySortDirection::Asc
    {
        return Err(ReadQueryError::CursorInvalid);
    }
    Ok(ReadOrderClause {
        field_id: order.field_id.clone(),
        field_type: order.field_type.clone(),
        direction: order.direction,
    })
}

fn read_filter_expr_from_cursor(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: &CursorFilterExpr,
) -> Result<ReadFilterExpr, ReadQueryError> {
    match filter {
        CursorFilterExpr::Binary { op, left, right } => Ok(ReadFilterExpr::Binary {
            op: match op {
                CursorLogicalOp::And => ReadLogicalOp::And,
                CursorLogicalOp::Or => ReadLogicalOp::Or,
            },
            left: Box::new(read_filter_expr_from_cursor(entity, operation, left)?),
            right: Box::new(read_filter_expr_from_cursor(entity, operation, right)?),
        }),
        CursorFilterExpr::Not { expr } => Ok(ReadFilterExpr::Not(Box::new(
            read_filter_expr_from_cursor(entity, operation, expr)?,
        ))),
        CursorFilterExpr::Group { expr } => Ok(ReadFilterExpr::Group(Box::new(
            read_filter_expr_from_cursor(entity, operation, expr)?,
        ))),
        CursorFilterExpr::Predicate { predicate } => {
            let field_type = query_field_type(entity, operation, &predicate.field_id)
                .ok_or(ReadQueryError::CursorInvalid)?;
            if field_type != predicate.field_type {
                return Err(ReadQueryError::CursorInvalid);
            }
            Ok(ReadFilterExpr::Predicate(ReadFilterPredicate {
                field_id: predicate.field_id.clone(),
                field_type: predicate.field_type.clone(),
                operator: read_operator_from_cursor(predicate.operator),
                values: predicate.values.clone(),
            }))
        }
    }
}

fn cursor_operator_from_read(operator: ReadFilterOperator) -> CursorFilterOperator {
    match operator {
        ReadFilterOperator::Eq => CursorFilterOperator::Eq,
        ReadFilterOperator::Ne => CursorFilterOperator::Ne,
        ReadFilterOperator::Lt => CursorFilterOperator::Lt,
        ReadFilterOperator::Le => CursorFilterOperator::Le,
        ReadFilterOperator::Gt => CursorFilterOperator::Gt,
        ReadFilterOperator::Ge => CursorFilterOperator::Ge,
        ReadFilterOperator::In => CursorFilterOperator::In,
        ReadFilterOperator::IsNull => CursorFilterOperator::IsNull,
        ReadFilterOperator::IsNotNull => CursorFilterOperator::IsNotNull,
        ReadFilterOperator::StartsWith => CursorFilterOperator::StartsWith,
        ReadFilterOperator::Contains => CursorFilterOperator::Contains,
        ReadFilterOperator::Within => CursorFilterOperator::Within,
    }
}

fn read_operator_from_cursor(operator: CursorFilterOperator) -> ReadFilterOperator {
    match operator {
        CursorFilterOperator::Eq => ReadFilterOperator::Eq,
        CursorFilterOperator::Ne => ReadFilterOperator::Ne,
        CursorFilterOperator::Lt => ReadFilterOperator::Lt,
        CursorFilterOperator::Le => ReadFilterOperator::Le,
        CursorFilterOperator::Gt => ReadFilterOperator::Gt,
        CursorFilterOperator::Ge => ReadFilterOperator::Ge,
        CursorFilterOperator::In => ReadFilterOperator::In,
        CursorFilterOperator::IsNull => ReadFilterOperator::IsNull,
        CursorFilterOperator::IsNotNull => ReadFilterOperator::IsNotNull,
        CursorFilterOperator::StartsWith => ReadFilterOperator::StartsWith,
        CursorFilterOperator::Contains => ReadFilterOperator::Contains,
        CursorFilterOperator::Within => ReadFilterOperator::Within,
    }
}

struct LookupBody {
    selector_id: String,
    values: Option<BTreeMap<String, Value>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LookupResolutionError {
    /// The admitted selector's `values` member is missing, has an unexpected
    /// key set, or carries an invalid scalar value.
    InvalidValues,
    /// The selector takes its values from a verified claim, so the body must
    /// not carry `values`.
    ValuesNotAccepted,
    Unresolved,
}

/// Parse a lookup body, naming `/selector` or `/values` when one of those
/// fixed members is missing or malformed. Unparseable JSON, non-object bodies,
/// and extra top-level caller-named members stay unlocated.
fn parse_lookup_body(body: &[u8]) -> Result<LookupBody, Option<RequestLocation>> {
    let value = parse_json_strict(body).map_err(|_| None)?;
    let object = value.as_object().ok_or(None)?;
    let selector_id = object
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| Some(RequestLocation::lookup_selector()))?;
    if selector_id.is_empty() {
        return Err(Some(RequestLocation::lookup_selector()));
    }
    let values = match object.get("values") {
        Some(Value::Object(values)) => Some(
            values
                .iter()
                .map(|(field, value)| (field.clone(), value.clone()))
                .collect(),
        ),
        Some(_) => return Err(Some(RequestLocation::lookup_values())),
        None => None,
    };
    let expected_len = if values.is_some() { 2 } else { 1 };
    if object.len() != expected_len {
        return Err(None);
    }
    Ok(LookupBody {
        selector_id: selector_id.to_owned(),
        values,
    })
}

fn resolve_lookup_selector(
    service: &HttpService,
    route: &CompiledRoute,
    surface: &AuthorizedSurface<'_>,
    claims: &VerifiedRequestClaims,
    body: &LookupBody,
) -> Result<CompiledLookupSelector, LookupResolutionError> {
    let selector = surface
        .entity
        .selector_profiles
        .get(&body.selector_id)
        .ok_or(LookupResolutionError::Unresolved)?;
    let profile = surface
        .entity
        .access_profiles
        .get(surface.context.selected_profile())
        .ok_or(LookupResolutionError::Unresolved)?;
    let grant = profile
        .lookups
        .iter()
        .find(|lookup| lookup.selector == body.selector_id)
        .ok_or(LookupResolutionError::Unresolved)?;
    let operation = lookup_query_operation_for_selector(service, route, surface, &body.selector_id)
        .ok_or(LookupResolutionError::Unresolved)?;
    let values = match grant.value_origin {
        LookupValueOrigin::Request => {
            let values = body
                .values
                .as_ref()
                .ok_or(LookupResolutionError::InvalidValues)?;
            lookup_request_values(surface.entity, selector, values)?
        }
        LookupValueOrigin::VerifiedClaim => {
            if body.values.is_some() {
                return Err(LookupResolutionError::ValuesNotAccepted);
            }
            lookup_verified_claim_values(surface.entity, selector, grant, claims)?
        }
    };
    Ok(CompiledLookupSelector {
        route_id: route.id.clone(),
        query_operation_id: operation.id.clone(),
        selector_id: selector.id.clone(),
        value_origin: grant.value_origin,
        values,
    })
}

fn lookup_request_values(
    entity: &CompiledEntity,
    selector: &crate::model::CompiledSelectorProfile,
    values: &BTreeMap<String, Value>,
) -> Result<Vec<LookupSelectorValue>, LookupResolutionError> {
    let expected = selector
        .fields
        .iter()
        .map(|field_id| {
            entity
                .stored_fields
                .iter()
                .find(|field| field.logical.id == *field_id)
                .map(|field| field.logical.api_name.as_str())
                .ok_or(LookupResolutionError::Unresolved)
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let actual = values.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if expected != actual {
        return Err(LookupResolutionError::InvalidValues);
    }
    selector
        .fields
        .iter()
        .map(|field_id| {
            let field = entity
                .fields
                .get(field_id)
                .ok_or(LookupResolutionError::Unresolved)?;
            let api_name = entity
                .stored_fields
                .iter()
                .find(|stored| stored.logical.id == *field_id)
                .map(|stored| stored.logical.api_name.as_str())
                .ok_or(LookupResolutionError::Unresolved)?;
            let value = lookup_json_scalar(
                values
                    .get(api_name)
                    .ok_or(LookupResolutionError::InvalidValues)?,
                &field.field_type,
            )?;
            Ok(LookupSelectorValue {
                field_id: field_id.clone(),
                field_type: field.field_type.clone(),
                value,
            })
        })
        .collect()
}

fn lookup_verified_claim_values(
    entity: &CompiledEntity,
    selector: &crate::model::CompiledSelectorProfile,
    grant: &crate::contract::LookupPermissionSource,
    claims: &VerifiedRequestClaims,
) -> Result<Vec<LookupSelectorValue>, LookupResolutionError> {
    selector
        .fields
        .iter()
        .map(|field_id| {
            let field = entity
                .fields
                .get(field_id)
                .ok_or(LookupResolutionError::Unresolved)?;
            let claim_name = grant
                .claim_mapping
                .get(field_id)
                .ok_or(LookupResolutionError::Unresolved)?;
            let claim = claims
                .direct_claim(claim_name)
                .ok_or(LookupResolutionError::Unresolved)?;
            let values = claim.values();
            if values.len() != 1 {
                return Err(LookupResolutionError::Unresolved);
            }
            let value = values
                .into_iter()
                .next()
                .ok_or(LookupResolutionError::Unresolved)?;
            crate::postgres::validate_field_value(&value, &field.field_type)
                .map_err(|_| LookupResolutionError::Unresolved)?;
            Ok(LookupSelectorValue {
                field_id: field_id.clone(),
                field_type: field.field_type.clone(),
                value,
            })
        })
        .collect()
}

fn lookup_json_scalar(
    value: &Value,
    field_type: &FieldTypeSource,
) -> Result<String, LookupResolutionError> {
    let value = match field_type {
        FieldTypeSource::Boolean => value
            .as_bool()
            .map(|value| value.to_string())
            .ok_or(LookupResolutionError::InvalidValues)?,
        FieldTypeSource::Int64 => value
            .as_i64()
            .map(|value| value.to_string())
            .ok_or(LookupResolutionError::InvalidValues)?,
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::Decimal { .. }
        | FieldTypeSource::Date
        | FieldTypeSource::Timestamp
        | FieldTypeSource::Uuid
        | FieldTypeSource::Reference { .. }
        | FieldTypeSource::VocabularyCode { .. } => value
            .as_str()
            .map(str::to_owned)
            .ok_or(LookupResolutionError::InvalidValues)?,
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => {
            return Err(LookupResolutionError::InvalidValues);
        }
    };
    crate::postgres::validate_field_value(&value, field_type)
        .map_err(|_| LookupResolutionError::InvalidValues)?;
    Ok(value)
}

fn filtered_schema(
    service: &HttpService,
    entity_id: &str,
    readable_fields: &BTreeSet<String>,
) -> Option<Value> {
    let entity = service.registry.entities().get(entity_id)?;
    let readable_api_names = entity
        .stored_fields
        .iter()
        .map(|field| &field.logical)
        .chain(entity.derived_fields.values().map(|field| &field.logical))
        .filter(|field| readable_fields.contains(&field.id))
        .map(|field| field.api_name.as_str())
        .collect::<BTreeSet<_>>();
    let path = format!("generated/schemas/{entity_id}.schema.json");
    let artifact = service.registry.artifacts().get(&path)?;
    let mut schema: Value = serde_json::from_slice(&artifact.bytes).ok()?;
    let object = schema.as_object_mut()?;
    let properties = object.get_mut("properties")?.as_object_mut()?;
    properties.retain(|field, _| readable_api_names.contains(field.as_str()));
    if let Some(required) = object.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|field| {
            field
                .as_str()
                .is_some_and(|field| readable_api_names.contains(field))
        });
    }
    object.remove("allOf");
    object.remove("x-registry-serverChecked");
    crate::artifacts::apply_entity_field_rules_schema(&mut schema, entity, Some(readable_fields));
    Some(schema)
}

struct MetadataEntity {
    id: String,
    dataset_identifier: String,
    route: String,
    operations: BTreeMap<Operation, (String, BTreeSet<String>)>,
    readable_fields: BTreeSet<String>,
    schema_path: String,
    mutation_policy: Option<Value>,
}

struct QueryOptions {
    parsed: strict_query::ParsedReadQuery,
    historical: Option<HistoricalQueryOptions>,
}

#[derive(Default)]
struct HistoricalQueryOptions {
    snapshot: Option<String>,
    valid_at: Option<String>,
}

impl QueryOptions {
    fn for_admission(raw: Option<&str>) -> Result<Self, QueryParseError> {
        let mut options = Self::default();
        options.parsed.access_profile = retired_page_admission_profile(raw)?;
        Ok(options)
    }

    fn parse(raw: Option<&str>, allow_read_query: bool) -> Result<Self, QueryParseError> {
        let Some(raw) = raw else {
            return Ok(Self::default());
        };
        if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
            return Err(QueryParseError::Invalid);
        }
        let mut pairs = Vec::new();
        for pair in raw.split('&') {
            let (name, value) = pair.split_once('=').ok_or(QueryParseError::Invalid)?;
            let name = percent_decode(name)?;
            let value = percent_decode(value).map_err(|error| {
                strict_query::QUERY_PARAMETERS
                    .into_iter()
                    .find(|parameter| *parameter == name)
                    .map_or(error, QueryParseError::InvalidAt)
            })?;
            pairs.push((name, value));
        }
        let parsed = strict_query::parse_read_query_located(pairs).map_err(located_parse_error)?;
        let result = Self {
            parsed,
            historical: None,
        };
        if !allow_read_query {
            if let Some(member) = result.first_query_member() {
                return Err(QueryParseError::InvalidAt(member));
            }
        }
        Ok(result)
    }

    fn parse_snapshot(raw: Option<&str>) -> Result<Self, QueryParseError> {
        let mut pairs = Vec::new();
        if let Some(raw) = raw {
            if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
                return Err(QueryParseError::Invalid);
            }
            for pair in raw.split('&') {
                let (name, value) = pair.split_once('=').ok_or(QueryParseError::Invalid)?;
                pairs.push((percent_decode(name)?, percent_decode(value)?));
            }
        }
        let parsed =
            strict_query::parse_snapshot_query_located(pairs).map_err(located_parse_error)?;
        Ok(Self {
            parsed: strict_query::ParsedReadQuery {
                access_profile: parsed.access_profile,
                as_of: None,
                mode: parsed.mode,
            },
            historical: Some(HistoricalQueryOptions {
                snapshot: parsed.snapshot,
                valid_at: parsed.valid_at,
            }),
        })
    }

    fn access_profile(&self) -> Option<&String> {
        self.parsed.access_profile.as_ref()
    }

    fn select_clause(&self) -> Option<&strict_query::SelectClause> {
        match &self.parsed.mode {
            strict_query::ParsedReadQueryMode::Query(options) => options.select.as_ref(),
            strict_query::ParsedReadQueryMode::SkipToken { .. } => None,
        }
    }

    fn query_options(&self) -> Option<&strict_query::ReadQueryOptions> {
        match &self.parsed.mode {
            strict_query::ParsedReadQueryMode::Query(options) => Some(options),
            strict_query::ParsedReadQueryMode::SkipToken { .. } => None,
        }
    }

    fn skiptoken(&self) -> Option<&str> {
        match &self.parsed.mode {
            strict_query::ParsedReadQueryMode::SkipToken { token } => Some(token),
            strict_query::ParsedReadQueryMode::Query(_) => None,
        }
    }

    fn has_non_projection_query_members(&self) -> bool {
        self.has_non_history_query_members()
    }

    /// The first query member a route without a query plan refuses, in a
    /// fixed order that never depends on the caller's grants.
    fn first_non_history_member(&self) -> Option<&'static str> {
        let options = self.query_options();
        [
            ("asOf", self.parsed.as_of.is_some()),
            ("cursor", self.skiptoken().is_some()),
            (
                "$filter",
                options.is_some_and(|options| options.filter.is_some()),
            ),
            (
                "$orderby",
                options.is_some_and(|options| options.orderby.is_some()),
            ),
            (
                "limit",
                options.is_some_and(|options| options.top.is_some()),
            ),
            (
                "$count",
                options.is_some_and(|options| options.count.is_some()),
            ),
            (
                "bbox",
                options.is_some_and(|options| options.bbox.is_some()),
            ),
        ]
        .into_iter()
        .find_map(|(name, present)| present.then_some(name))
    }

    fn first_non_projection_member(&self) -> Option<&'static str> {
        self.first_non_history_member()
    }

    fn has_non_history_query_members(&self) -> bool {
        self.parsed.as_of.is_some()
            || self.skiptoken().is_some()
            || self.query_options().is_some_and(|options| {
                options.filter.is_some()
                    || options.orderby.is_some()
                    || options.top.is_some()
                    || options.count.is_some()
                    || options.bbox.is_some()
            })
    }

    fn include_actions(&self) -> bool {
        self.query_options()
            .is_some_and(|options| options.include_actions)
    }

    fn included_actions(&self) -> Option<&[String]> {
        self.query_options()
            .and_then(|options| options.actions.as_deref())
    }

    fn first_include_member(&self) -> Option<&'static str> {
        let options = self.query_options()?;
        if options.include_actions {
            Some("include")
        } else if options.actions.is_some() {
            Some("actions")
        } else {
            None
        }
    }

    /// The first read query member a route that takes none refuses, in a
    /// fixed order that never depends on the caller's grants.
    fn first_query_member(&self) -> Option<&'static str> {
        if self.select_clause().is_some() {
            return Some("$select");
        }
        self.first_non_projection_member()
            .or_else(|| self.first_include_member())
    }
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            parsed: strict_query::ParsedReadQuery {
                access_profile: None,
                as_of: None,
                mode: strict_query::ParsedReadQueryMode::Query(
                    strict_query::ReadQueryOptions::default(),
                ),
            },
            historical: None,
        }
    }
}

fn located_parse_error(
    (_, parameter): (strict_query::QueryParseError, Option<&'static str>),
) -> QueryParseError {
    parameter.map_or(QueryParseError::Invalid, QueryParseError::InvalidAt)
}

/// A refused query string. `InvalidAt` names the one fixed parameter at
/// fault, never a caller-supplied parameter or field name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueryParseError {
    Invalid,
    InvalidAt(&'static str),
}

impl QueryParseError {
    fn problem(self) -> Response {
        match self {
            Self::Invalid => invalid_query(),
            Self::InvalidAt(parameter) => invalid_query_at(parameter),
        }
    }
}

/// A refused read query. `InvalidAt` names the one fixed parameter at fault.
#[derive(Clone, Debug, Eq, PartialEq)]
enum ReadQueryError {
    Invalid,
    InvalidAt(&'static str),
    /// The grant requires search criteria the list did not carry. Holds the
    /// acceptable `{fields, minimumLength?}` alternatives using API names.
    FilterRequired(Vec<crate::model::RequiredFilterAlternative>),
    CursorInvalid,
}

impl ReadQueryError {
    /// Locate an unlocated refusal at `parameter`; a located or cursor
    /// refusal keeps its own answer.
    fn at(self, parameter: &'static str) -> Self {
        match self {
            Self::Invalid => Self::InvalidAt(parameter),
            other => other,
        }
    }

    fn problem(&self) -> Response {
        match self {
            Self::Invalid => invalid_query(),
            Self::InvalidAt(parameter) => invalid_query_at(parameter),
            Self::FilterRequired(alternatives) => {
                crate::correlation::filter_required_response(alternatives.clone())
            }
            Self::CursorInvalid => cursor_invalid(),
        }
    }
}

/// Detect retired page names independently of other query faults. Ignore
/// values here so aliases remain identifiable alongside malformed input.
fn has_retired_page_parameter(raw: Option<&str>) -> bool {
    raw.filter(|raw| raw.len() <= MAX_RAW_QUERY_BYTES)
        .is_some_and(|raw| {
            raw.split('&').any(|pair| {
                let name = pair.split_once('=').map_or(pair, |(name, _)| name);
                matches!(
                    percent_decode(name).ok().as_deref(),
                    Some("$top" | "$skiptoken")
                )
            })
        })
}

/// Read the explicit selector without allowing a malformed or repeated
/// selector to fall back to default profile selection.
fn retired_page_admission_profile(raw: Option<&str>) -> Result<Option<String>, QueryParseError> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(QueryParseError::Invalid);
    }
    let mut selected = None;
    for pair in raw.split('&') {
        let (name, value) = pair
            .split_once('=')
            .map_or((pair, None), |(name, value)| (name, Some(value)));
        if percent_decode(name).ok().as_deref() != Some("accessProfile") {
            continue;
        }
        let value = percent_decode(value.ok_or(QueryParseError::InvalidAt("accessProfile"))?)
            .map_err(|_| QueryParseError::InvalidAt("accessProfile"))?;
        if !strict_query::valid_config_identifier(&value) || selected.replace(value).is_some() {
            return Err(QueryParseError::InvalidAt("accessProfile"));
        }
    }
    Ok(selected)
}

/// Extract only the selector needed for admission. Full validation follows
/// authorization, so malformed options cannot reveal an inaccessible target.
fn admission_profile(raw: Option<&str>) -> Option<String> {
    raw.filter(|raw| raw.len() <= MAX_RAW_QUERY_BYTES)?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(name, value)| {
            (percent_decode(name).ok().as_deref() == Some("accessProfile"))
                .then(|| percent_decode(value).ok())
                .flatten()
        })
}

fn percent_decode(value: &str) -> Result<String, QueryParseError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let high = hex(bytes[index + 1]).ok_or(QueryParseError::Invalid)?;
                let low = hex(bytes[index + 2]).ok_or(QueryParseError::Invalid)?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'%' => return Err(QueryParseError::Invalid),
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| QueryParseError::Invalid)
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Invoke => "invoke",
        Operation::Get => "get",
        Operation::List => "list",
        Operation::Lookup => "lookup",
        Operation::Create => "create",
        Operation::Patch => "patch",
        Operation::Tombstone => "tombstone",
        Operation::Batch => "batch",
        Operation::Revisions => "revisions",
        Operation::Snapshot => "snapshot",
        Operation::Import => "import",
        Operation::Start => "start",
        Operation::Reference => "reference",
    }
}

fn valid_canonical_record_uuid(value: &str) -> bool {
    value.len() == 36
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.to_string() == value)
}

fn canonical_revision(value: &str) -> Option<i64> {
    let revision = value.parse::<i64>().ok()?;
    (revision > 0 && revision.to_string() == value).then_some(revision)
}

fn method_name(method: crate::model::HttpMethod) -> &'static str {
    match method {
        crate::model::HttpMethod::Delete => "delete",
        crate::model::HttpMethod::Get => "get",
        crate::model::HttpMethod::Patch => "patch",
        crate::model::HttpMethod::Post => "post",
    }
}

/// The 404 that hides whether the target exists or what the caller may see.
/// The check names, for the operator only, which rule refused.
fn concealed(check: FailedCheck) -> Response {
    refusal_problem(ProblemCode::ResourceNotFound, check)
}

/// The 403 for a verified token whose caller no access profile admits on this
/// route or operation.
pub(crate) fn profile_not_authorized(check: FailedCheck) -> Response {
    refusal_problem(ProblemCode::ProfileNotAuthorized, check)
}

/// [`profile_not_authorized`] with a whole note, so a remedy reaches the
/// operator log line.
pub(crate) fn profile_not_authorized_with_note(
    note: registry_platform_authcommon::RefusalNote,
) -> Response {
    refusal_problem_with_note(ProblemCode::ProfileNotAuthorized, note)
}

/// The 404 of a path or method the service does not serve. No check refused
/// the caller, so nothing is counted.
fn unknown_route() -> Response {
    build_problem(
        ProblemCode::ResourceNotFound,
        ProblemCode::ResourceNotFound.description(),
    )
}

fn unavailable() -> Response {
    fixed_problem(ProblemCode::SourceUnavailable)
}

fn field_encryption_unavailable() -> Response {
    fixed_problem(ProblemCode::RuntimeFieldEncryptionUnavailable)
}

/// The refusal of a request whose access headers were not admitted. A missing
/// or invalid access reason is named, because the caller can repair it. A
/// refused forwarded attribution stays concealed.
fn access_binding_refusal(refusal: context::AccessBindingRefusal) -> Response {
    match refusal {
        context::AccessBindingRefusal::Attribution => concealed(FailedCheck::Delegation),
        context::AccessBindingRefusal::ReasonRequired => {
            fixed_problem(ProblemCode::RequestAccessReasonRequired)
        }
    }
}

fn invalid_query() -> Response {
    fixed_problem(ProblemCode::QueryInvalid)
}

/// The registered `query.invalid` refusal naming the fixed query parameter at
/// fault. A field name inside the parameter's value is never named, so an
/// unknown and a withheld field answer the same problem.
fn invalid_query_at(parameter: &'static str) -> Response {
    invalid_query_at_with_detail(parameter, "The query request is invalid.")
}

fn invalid_query_at_with_detail(parameter: &'static str, detail: &'static str) -> Response {
    debug_assert!(crate::problem_location::is_query_parameter_location(
        parameter
    ));
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        "Bad Request",
        detail,
        "query.invalid",
        parameter,
    )
}

fn cursor_invalid() -> Response {
    fixed_problem(ProblemCode::QueryCursorInvalid)
}

fn lookup_unresolved() -> Response {
    fixed_problem(ProblemCode::LookupUnresolved)
}

fn public_deployment_prefix(service: &HttpService) -> &str {
    service
        .public_origin
        .as_ref()
        .map_or("", |origin| origin.deployment_prefix())
}

fn public_deployment_base_path(service: &HttpService) -> &str {
    let prefix = public_deployment_prefix(service);
    if prefix.is_empty() {
        "/"
    } else {
        prefix
    }
}

fn exact_read(
    response: HeldReadResponse,
    entity: &CompiledEntity,
    deployment_prefix: &str,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, response.content_type())
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization, accept");
    if matches!(
        response.content_type(),
        "application/json" | "application/ld+json"
    ) {
        let Ok(link) = record_profile::link_header_value(entity, deployment_prefix) else {
            return unavailable();
        };
        builder = builder.header(LINK, link);
    }
    if let Some(etag) = response.strong_etag() {
        let Ok(etag) = HeaderValue::from_bytes(etag) else {
            return unavailable();
        };
        builder = builder.header(ETAG, etag);
    }
    builder
        .body(Body::from(response.body().to_vec()))
        .unwrap_or_else(|_| unavailable())
}

fn exact_read_no_store(
    response: HeldReadResponse,
    entity: &CompiledEntity,
    deployment_prefix: &str,
) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, response.content_type())
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization, accept");
    if matches!(
        response.content_type(),
        "application/json" | "application/ld+json"
    ) {
        let Ok(link) = record_profile::link_header_value(entity, deployment_prefix) else {
            return unavailable();
        };
        builder = builder.header(LINK, link);
    }
    builder
        .body(Body::from(response.body().to_vec()))
        .unwrap_or_else(|_| unavailable())
}

fn exact_non_record_no_store(response: HeldReadResponse) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, response.content_type())
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization, accept")
        .body(Body::from(response.body().to_vec()))
        .unwrap_or_else(|_| unavailable())
}

fn negotiated_read_representation(headers: &HeaderMap) -> CursorRepresentation {
    let mut json_quality: Option<(u16, u8)> = None;
    let mut json_ld_quality: Option<(u16, u8)> = None;
    let mut geojson_quality: Option<(u16, u8)> = None;
    for value in headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
    {
        for media_range in value.split(',') {
            let mut parts = media_range.split(';');
            let media = parts.next().unwrap_or_default().trim();
            let quality = accept_quality(parts);
            if quality == 0 {
                continue;
            }
            if media.eq_ignore_ascii_case("application/geo+json") {
                geojson_quality = Some(geojson_quality.unwrap_or_default().max((quality, 3)));
            } else if media.eq_ignore_ascii_case("application/ld+json") {
                json_ld_quality = Some(json_ld_quality.unwrap_or_default().max((quality, 3)));
            } else if media.eq_ignore_ascii_case("application/json") {
                json_quality = Some(json_quality.unwrap_or_default().max((quality, 3)));
            } else if media == "*/*" || media.eq_ignore_ascii_case("application/*") {
                json_quality = Some(json_quality.unwrap_or_default().max((quality, 1)));
            }
        }
    }
    let json = json_quality.unwrap_or_default();
    let json_ld = json_ld_quality.unwrap_or_default();
    let geojson = geojson_quality.unwrap_or_default();
    if geojson_quality.is_some() && geojson > json && geojson > json_ld {
        CursorRepresentation::GeoJson
    } else if json_ld_quality.is_some() && json_ld > json {
        CursorRepresentation::JsonLd
    } else {
        CursorRepresentation::Json
    }
}

fn negotiated_json_representation(headers: &HeaderMap) -> CursorRepresentation {
    match negotiated_read_representation(headers) {
        CursorRepresentation::JsonLd => CursorRepresentation::JsonLd,
        CursorRepresentation::Json | CursorRepresentation::GeoJson => CursorRepresentation::Json,
    }
}

fn negotiated_record_representation(headers: &HeaderMap) -> RecordRepresentation {
    match negotiated_json_representation(headers) {
        CursorRepresentation::JsonLd => RecordRepresentation::JsonLd,
        CursorRepresentation::Json | CursorRepresentation::GeoJson => RecordRepresentation::Json,
    }
}

fn accept_quality<'a>(parameters: impl Iterator<Item = &'a str>) -> u16 {
    for parameter in parameters {
        let Some((name, value)) = parameter.trim().split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("q") {
            continue;
        }
        return parse_accept_quality(value.trim()).unwrap_or(0);
    }
    1000
}

fn parse_accept_quality(value: &str) -> Option<u16> {
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let base = match whole {
        "0" => 0,
        "1" if fraction.chars().all(|character| character == '0') => 1000,
        _ => return None,
    };
    if base == 1000 {
        return Some(base);
    }
    if fraction.len() > 3 || !fraction.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    let mut scaled = 0u16;
    let mut factor = 100u16;
    for digit in fraction.bytes() {
        scaled += u16::from(digit - b'0') * factor;
        factor /= 10;
    }
    Some(scaled)
}

fn geojson_available(surface: &AuthorizedSurface<'_>) -> bool {
    if surface.read_path.is_some() {
        return false;
    }
    let Some(geojson) = surface.response_entity.geojson.as_ref() else {
        return false;
    };
    surface.readable_fields.contains(&geojson.geometry_field)
        && data_field_type(surface.response_entity, &geojson.geometry_field)
            .is_some_and(FieldTypeSource::is_crs84_geometry)
}

fn exact_mutation(
    response: &HeldResponse,
    response_entity: Option<&CompiledEntity>,
    deployment_prefix: &str,
    field_encryption: Option<&crate::field_encryption::FieldEncryptionService>,
) -> Response {
    // The held body keeps sealed members in the idempotency cache; this is the
    // one authorized edge both fresh and replayed bodies are opened at.
    let Ok(body) = opened_held_body(response, response_entity, field_encryption) else {
        return field_encryption_unavailable();
    };
    let mut builder = Response::builder()
        .status(response.status())
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization, accept");
    for (name, value) in response.headers() {
        let value = match (name, response_entity) {
            (PermittedResponseHeader::Link, Some(entity)) => {
                let Ok(value) = record_profile::link_header_value(entity, deployment_prefix) else {
                    return unavailable();
                };
                value.into_bytes()
            }
            (PermittedResponseHeader::Location, _) => {
                let Ok(path) = std::str::from_utf8(value) else {
                    return unavailable();
                };
                if !path.starts_with('/') || path.starts_with("//") {
                    return unavailable();
                }
                format!("{deployment_prefix}{path}").into_bytes()
            }
            _ => value.to_vec(),
        };
        let Ok(value) = HeaderValue::from_bytes(&value) else {
            return unavailable();
        };
        builder = match name {
            PermittedResponseHeader::ContentType => builder.header(CONTENT_TYPE, value),
            PermittedResponseHeader::Etag => builder.header("etag", value),
            PermittedResponseHeader::Link => builder.header(LINK, value),
            PermittedResponseHeader::Location => builder.header("location", value),
            PermittedResponseHeader::ReprDigest => builder.header("repr-digest", value),
        };
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| unavailable())
}

/// Open the sealed members of one held response body at the serve edge.
///
/// Fresh and replayed bodies both arrive here with encrypted members still in
/// their tagged envelope form, so the idempotency cache holds ciphertext while
/// the caller receives opened plaintext. Key state is required only by a body
/// that actually carries a member map to open; entities without encrypted
/// fields and bodies of shapes that carry no domain data pass through
/// byte-identical without touching it. Absent key state and any open failure
/// fail the whole response closed with the field-encryption problem,
/// value-free.
fn opened_held_body(
    response: &HeldResponse,
    response_entity: Option<&CompiledEntity>,
    field_encryption: Option<&crate::field_encryption::FieldEncryptionService>,
) -> Result<Vec<u8>, ()> {
    let Some(entity) = response_entity else {
        return Ok(response.body().to_vec());
    };
    if !entity
        .fields
        .values()
        .any(|field| field.encryption.is_some())
    {
        return Ok(response.body().to_vec());
    }
    let mut body = parse_json_strict(response.body()).map_err(|_| ())?;
    let root = body.as_object_mut().ok_or(())?;
    let mut service: Option<&crate::field_encryption::FieldEncryptionService> = None;
    let mut key_state = || -> Result<&crate::field_encryption::FieldEncryptionService, ()> {
        match service {
            Some(resolved) => Ok(resolved),
            None => {
                let resolved = field_encryption.ok_or(())?;
                service = Some(resolved);
                Ok(resolved)
            }
        }
    };
    let mut opened = false;
    if let Some(record) = root.get_mut("data").and_then(Value::as_object_mut) {
        // A single-record body names its record once, beside the domain data
        // its sealed members live in.
        let record_id = record
            .get("recordId")
            .and_then(Value::as_str)
            .filter(|identifier| !identifier.is_empty())
            .ok_or(())?
            .to_owned();
        if let Some(domain_data) = record.get_mut("domainData").and_then(Value::as_object_mut) {
            let service = key_state()?;
            crate::field_encryption::open_member_map(
                entity,
                &record_id,
                domain_data,
                service,
                true,
            )
            .map_err(|_| ())?;
            opened = true;
        }
    }
    if let Some(results) = root.get_mut("results").and_then(Value::as_array_mut) {
        // A batch body names each record beside its item's domain data, and
        // the shared per-record opening serves it. The immediate-action
        // body's results member is an object, not an array, and carries no
        // domain data, so it never reaches the helper. An idempotency answer
        // is stored under the package that produced it and the mutation
        // boundary already verified the durable activation before this serve,
        // so no package change can sit between the stored bytes and here:
        // retirement is impossible and any envelope-shaped member is caller
        // data, never ciphertext a successor retired.
        opened |= crate::field_encryption::open_batch_result_members(
            entity,
            results,
            field_encryption,
            false,
        )
        .map_err(|_| ())?;
    }
    if !opened {
        // Nothing needed opening; the held bytes serve exactly as stored.
        return Ok(response.body().to_vec());
    }
    serde_json::to_vec(&body).map_err(|_| ())
}

async fn bounded_body(body: Body) -> Result<Vec<u8>, ()> {
    bounded_body_to(body, MAX_MUTATION_BODY_BYTES).await
}

async fn bounded_body_to(body: Body, maximum_bytes: usize) -> Result<Vec<u8>, ()> {
    let bytes = to_bytes(body, maximum_bytes).await.map_err(|_| ())?;
    if bytes.is_empty() {
        return Err(());
    }
    Ok(bytes.to_vec())
}

struct ParsedBatchBody {
    items: Vec<BatchMutationItem>,
    change_context: Option<crate::history_context::ChangeContext>,
}

#[derive(Debug)]
enum BatchBodyRefusal {
    Invalid(Option<RequestLocation>),
    RetiredRecordIdentifier(RequestLocation),
}

impl IntoResponse for BatchBodyRefusal {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid(location) => body_refusal(location),
            Self::RetiredRecordIdentifier(location) => {
                let code = ProblemCode::RequestInvalid;
                crate::correlation::problem_response_with_field_path(
                    StatusCode::BAD_REQUEST,
                    code.title(),
                    "replace recordIdentifier with recordId in the patch item",
                    code.code(),
                    location.as_str(),
                )
            }
        }
    }
}

/// Parse a batch body, naming the fixed member at fault. A member name the
/// caller invented is never named: the location stops at its container.
fn parse_batch_body(
    body: &[u8],
    maximum_items: usize,
) -> Result<ParsedBatchBody, BatchBodyRefusal> {
    let value = parse_json_strict(body).map_err(|_| BatchBodyRefusal::Invalid(None))?;
    let object = value.as_object().ok_or(BatchBodyRefusal::Invalid(None))?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "items" | "changeContext"))
    {
        return Err(BatchBodyRefusal::Invalid(None));
    }
    let change_context = object
        .get("changeContext")
        .map(crate::history_context::ChangeContext::parse_json)
        .transpose()
        .map_err(|_| BatchBodyRefusal::Invalid(Some(RequestLocation::batch_change_context())))?;
    let items = object
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| BatchBodyRefusal::Invalid(Some(RequestLocation::batch_items())))?;
    if items.is_empty() || items.len() > maximum_items {
        return Err(BatchBodyRefusal::Invalid(Some(
            RequestLocation::batch_items(),
        )));
    }
    let items = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let at = |member| {
                BatchBodyRefusal::Invalid(Some(RequestLocation::batch_item(index, member)))
            };
            let object = item.as_object().ok_or_else(|| at(None))?;
            match object.get("operation").and_then(Value::as_str) {
                Some("create") => {
                    let data = object
                        .get("data")
                        .and_then(Value::as_object)
                        .ok_or_else(|| at(Some(BatchItemMember::Data)))?;
                    if object.len() != 2 {
                        return Err(at(None));
                    }
                    Ok(BatchMutationItem::Create(data.clone()))
                }
                Some("patch") => {
                    if object.contains_key("recordIdentifier") {
                        return Err(BatchBodyRefusal::RetiredRecordIdentifier(
                            RequestLocation::batch_item(index, Some(BatchItemMember::RecordId)),
                        ));
                    }
                    let record_id = object
                        .get("recordId")
                        .and_then(Value::as_str)
                        .filter(|record_id| {
                            Uuid::parse_str(record_id)
                                .is_ok_and(|identifier| identifier.to_string() == *record_id)
                        })
                        .ok_or_else(|| at(Some(BatchItemMember::RecordId)))?;
                    let expected_etag = object
                        .get("ifMatch")
                        .and_then(Value::as_str)
                        .filter(|etag| valid_if_match(etag))
                        .ok_or_else(|| at(Some(BatchItemMember::IfMatch)))?;
                    let patch = object
                        .get("patch")
                        .ok_or_else(|| at(Some(BatchItemMember::Patch)))?;
                    if object.len() != 4 {
                        return Err(at(None));
                    }
                    let patch = parse_json_patch_document(patch.clone()).map_err(|error| {
                        match error.in_batch_item(index) {
                            MutationError::InvalidRequestAt(location) => {
                                BatchBodyRefusal::Invalid(Some(location))
                            }
                            _ => at(Some(BatchItemMember::Patch)),
                        }
                    })?;
                    Ok(BatchMutationItem::Patch {
                        record_id: record_id.to_owned(),
                        expected_etag: expected_etag.to_owned(),
                        patch,
                    })
                }
                _ => Err(at(Some(BatchItemMember::Operation))),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ParsedBatchBody {
        items,
        change_context,
    })
}

async fn body_is_empty(body: Body) -> bool {
    to_bytes(body, 0).await.is_ok_and(|bytes| bytes.is_empty())
}

/// Parse a create body, naming `/data` when that fixed member is absent or
/// not an object. A member beside it is caller-named and stays unlocated.
fn parse_create_body(body: &[u8]) -> Result<Map<String, Value>, Option<RequestLocation>> {
    let value = parse_json_strict(body).map_err(|_| None)?;
    let object = value.as_object().ok_or(None)?;
    let data = object
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| Some(RequestLocation::data()))?;
    if object.len() != 1 {
        return Err(None);
    }
    Ok(data.clone())
}

/// The `request.invalid` refusal of a request body, located when one fixed
/// member is at fault.
fn body_refusal(location: Option<RequestLocation>) -> Response {
    location.map_or_else(invalid_request, |location| invalid_request_at(&location))
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn single_content_type(headers: &HeaderMap, expected: &str) -> bool {
    single_header(headers, CONTENT_TYPE.as_str()) == Some(expected)
}

#[allow(clippy::result_large_err)] // HTTP errors carry their complete response.
fn required_idempotency_key(headers: &HeaderMap) -> Result<&str, Response> {
    registry_platform_httpsec::extract_idempotency_key(headers).map_err(|error| match error {
        registry_platform_httpsec::IdempotencyKeyError::Missing => missing_idempotency_key(),
        registry_platform_httpsec::IdempotencyKeyError::Duplicate
        | registry_platform_httpsec::IdempotencyKeyError::Invalid => invalid_idempotency_key(),
    })
}

fn unexpected_idempotency_key() -> Response {
    missing_idempotency_key()
}

fn valid_if_match(value: &str) -> bool {
    value.len() > 7
        && value.len() <= 256
        && value.starts_with("\"breg-")
        && value.ends_with('"')
        && value.as_bytes()[1..value.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e))
}

fn invalid_request() -> Response {
    fixed_problem(ProblemCode::RequestInvalid)
}

/// The registered `request.invalid` refusal located at one closed write-body
/// member (see [`crate::problem_location`]).
fn invalid_request_at(location: &RequestLocation) -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        "Bad Request",
        "The request is invalid.",
        "request.invalid",
        location.as_str(),
    )
}

/// A malformed or repeated `Idempotency-Key` answers `idempotency.key-invalid`
/// and names the header.
fn invalid_idempotency_key() -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        ProblemCode::IdempotencyKeyInvalid.title(),
        ProblemCode::IdempotencyKeyInvalid.description(),
        ProblemCode::IdempotencyKeyInvalid.code(),
        crate::problem_location::IDEMPOTENCY_KEY_HEADER,
    )
}

/// A required mutation header was absent. The problem keeps the registered
/// `request.invalid` detail, which typed clients match exactly, and names the
/// header in `fieldPath` so the fix is discoverable from the response instead
/// of the generated OpenAPI: the header name is a fixed, known constant, not
/// request content.
fn missing_idempotency_key() -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        "Bad Request",
        "The request is invalid.",
        "request.invalid",
        crate::problem_location::IDEMPOTENCY_KEY_HEADER,
    )
}

/// A batch refuses an `If-Match` header, because each item carries its own
/// `ifMatch`. The problem names the fixed header, never its value.
fn unexpected_batch_if_match() -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::BAD_REQUEST,
        "Bad Request",
        "The request is invalid.",
        "request.invalid",
        crate::problem_location::IF_MATCH_HEADER,
    )
}

fn unsupported_media_type() -> Response {
    fixed_problem(ProblemCode::UnsupportedMediaType)
}

fn precondition_required() -> Response {
    fixed_problem(ProblemCode::PreconditionRequired)
}

fn precondition_failed() -> Response {
    fixed_problem(ProblemCode::PreconditionFailed)
}

fn attachment_slot_problem(problem: ProblemCode, slot: &str) -> Response {
    crate::correlation::problem_response_with_field_path(
        StatusCode::from_u16(problem.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        problem.title(),
        problem.description(),
        problem.code(),
        format!(
            "/attachments/{}",
            slot.replace('~', "~0").replace('/', "~1")
        ),
    )
}

fn membership_precondition_problem(correlation: &RequestCorrelation) -> Response {
    precondition_problem_for(FailedCheck::Membership, correlation)
}

/// The precondition answer for a refusal whose check only the operator's log
/// may name.
fn precondition_problem_for(check: FailedCheck, correlation: &RequestCorrelation) -> Response {
    crate::correlation::record_refusal_check(check, correlation);
    precondition_failed()
}

fn mutation_problem(error: MutationError) -> Response {
    let check = error.failed_check();
    let response = mutation_problem_response(error);
    match check {
        Some(check) => crate::correlation::note_refusal(response, check),
        None => response,
    }
}

fn mutation_problem_response(error: MutationError) -> Response {
    match error {
        MutationError::InvalidRequest | MutationError::InvalidTimerWindow { .. } => {
            invalid_request()
        }
        MutationError::InvalidRequestAt(location) => invalid_request_at(&location),
        // Only `direct_write_problem` knows the caller, so only it names Actions.
        MutationError::ProposalRequired { .. } => {
            crate::correlation::proposal_required_response(Vec::new())
        }
        MutationError::AuthorizationRefused(_)
        | MutationError::PreconditionFailed
        | MutationError::MembershipPreconditionFailed
        | MutationError::ReplayOutsideBoundary
        | MutationError::ProposalTargetChanged
        | MutationError::FieldGuardFailed { .. }
        | MutationError::ProposalGuardFailed(_)
        | MutationError::TimerGenerationUnsupported => precondition_failed(),
        MutationError::ProposalEvaluationContractRetired => {
            fixed_problem(ProblemCode::ProposalEvaluationContractRetired)
        }
        MutationError::MembershipWriteOutsideBoundary => {
            refusal_problem(ProblemCode::WriteOutsideBoundary, FailedCheck::Membership)
        }
        MutationError::ActingForNotHeld => acting_for::acting_for_not_held(),
        MutationError::ActingForNotApplicable => acting_for::acting_for_not_applicable(),
        MutationError::WriteOutsideBoundary => {
            refusal_problem(ProblemCode::WriteOutsideBoundary, FailedCheck::RowBoundary)
        }
        MutationError::ActionReceiptAbsent => fixed_problem(ProblemCode::ActionReceiptAbsent),
        MutationError::Conflict
        | MutationError::ProposalUniqueConflict
        | MutationError::ProposalIdentifierExhausted => {
            fixed_problem(ProblemCode::MutationConflict)
        }
        MutationError::MembershipValidityOverlap => {
            fixed_problem(ProblemCode::MembershipValidityOverlap)
        }
        MutationError::HierarchyCycle => fixed_problem(ProblemCode::HierarchyCycle),
        MutationError::HierarchyTooDeep => fixed_problem(ProblemCode::HierarchyTooDeep),
        MutationError::HierarchyMoveTooLarge => fixed_problem(ProblemCode::HierarchyMoveTooLarge),
        MutationError::ProposalRejected => fixed_problem(ProblemCode::ProposalRejected),
        MutationError::ProposalSubjectNotCaller => refusal_problem(
            ProblemCode::ProposalSubjectNotCaller,
            FailedCheck::Ownership,
        ),
        MutationError::ActingForTargetOutsideParty => {
            fixed_problem(ProblemCode::ActingForTargetOutsideParty)
        }
        MutationError::ActingForTransferRefused => {
            fixed_problem(ProblemCode::ActingForTransferRefused)
        }
        MutationError::ProposalSubjectChanged => fixed_problem(ProblemCode::ProposalSubjectChanged),
        MutationError::ProposalStartAuthorityRefused => {
            fixed_problem(ProblemCode::ProposalStartAuthorityRefused)
        }
        MutationError::ProposalMessageLimitReached => {
            fixed_problem(ProblemCode::ProposalMessageLimitReached)
        }
        MutationError::AttachmentSlotWriteOnce => {
            fixed_problem(ProblemCode::AttachmentSlotWriteOnce)
        }
        MutationError::AttachmentTooLarge => fixed_problem(ProblemCode::AttachmentTooLarge),
        MutationError::FormUndeclared => fixed_problem(ProblemCode::ProposalFormUndeclared),
        MutationError::FormLimitReached => fixed_problem(ProblemCode::ProposalFormLimitReached),
        MutationError::AttachmentLimitReached => fixed_problem(ProblemCode::AttachmentLimitReached),
        MutationError::AttachmentRequired { slot } => {
            attachment_slot_problem(ProblemCode::AttachmentRequired, &slot)
        }
        MutationError::AttachmentNotAllowed { slot } => {
            attachment_slot_problem(ProblemCode::AttachmentNotAllowed, &slot)
        }
        MutationError::AttachmentDocumentType { slot } => {
            attachment_slot_problem(ProblemCode::AttachmentDocumentType, &slot)
        }
        MutationError::AttachmentVerificationPending { slot } => {
            attachment_slot_problem(ProblemCode::AttachmentVerificationPending, &slot)
        }
        MutationError::AttachmentVerificationRejected { slot } => {
            attachment_slot_problem(ProblemCode::AttachmentVerificationRejected, &slot)
        }
        MutationError::AttachmentContentType => fixed_problem(ProblemCode::AttachmentContentType),
        MutationError::AttachmentDigestMismatch => {
            fixed_problem(ProblemCode::AttachmentDigestMismatch)
        }
        MutationError::ProposalReviewResultMismatch => {
            fixed_problem(ProblemCode::ProposalReviewResultMismatch)
        }
        MutationError::IdempotencyConflict => fixed_problem(ProblemCode::IdempotencyConflict),
        MutationError::IdempotencyExpired => fixed_problem(ProblemCode::IdempotencyExpired),
        MutationError::IngestionRefusal(refusal) => ingestion::batch_refusal_problem(refusal),
        // Only operator maintenance can produce `MigrationLockHeld` and
        // `PackagePinMismatch`; request handling never reaches those two, but
        // the match stays exhaustive over the whole closed vocabulary.
        MutationError::Unavailable
        | MutationError::RetryableConflict
        | MutationError::MembershipKeyDrift
        | MutationError::CommitUnresolved
        | MutationError::MigrationLockHeld
        | MutationError::PostureMismatch { .. }
        | MutationError::PackagePinMismatch(_) => fixed_problem(ProblemCode::ServiceUnavailable),
        MutationError::ActionRefusal(refusal) => {
            crate::correlation::action_refusal_response(refusal)
        }
        MutationError::ActionEvidenceFailure {
            failure: crate::mutation::EvidenceFailure::UnmetPredicate,
            ..
        } => precondition_failed(),
        MutationError::ActionEvidenceFailure {
            failure: crate::mutation::EvidenceFailure::Cancelled,
            ..
        } => fixed_problem(ProblemCode::ServiceUnavailable),
        MutationError::ActionEvidenceFailure {
            capability,
            failure: crate::mutation::EvidenceFailure::Dependency(_),
        } => crate::correlation::action_evidence_failure_response(capability),
        MutationError::ActionHandlerFailure(error) => match error {
            crate::action_handler::ActionHandlerError::Input => invalid_request(),
            crate::action_handler::ActionHandlerError::Evidence => {
                fixed_problem(ProblemCode::ActionEvidenceFailed)
            }
            crate::action_handler::ActionHandlerError::Deadline => {
                fixed_problem(ProblemCode::ServiceUnavailable)
            }
            _ => fixed_problem(ProblemCode::ActionHandlerFailed),
        },
        MutationError::FieldPatternViolation {
            entity_id,
            field_id,
            api_name,
        } => crate::correlation::field_pattern_response(entity_id, field_id, api_name),
        MutationError::RowLocalConstraintViolation(violation) => {
            crate::correlation::row_local_constraint_response(*violation)
        }
        MutationError::FieldRuleFailed(failure) => {
            crate::correlation::field_rule_failed_response(failure)
        }
        // Only `api::proposals::field_rule_failure_response` may name the rule.
        MutationError::ProposalFieldRuleFailed(failure) => {
            crate::correlation::field_rule_failed_response(Box::new(failure.unnamed))
        }
        MutationError::FieldEncryptionUnavailable => {
            fixed_problem(ProblemCode::RuntimeFieldEncryptionUnavailable)
        }
    }
}

/// The answer to a direct Record write that failed after its caller was
/// admitted to the write route.
fn direct_write_problem(
    error: MutationError,
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    entity_id: &str,
    readable_fields: &BTreeSet<String>,
    correlation: &RequestCorrelation,
) -> Response {
    match error {
        MutationError::ProposalRequired { operation } => {
            crate::correlation::proposal_required_response(actions::startable_for(
                service, claims, entity_id, operation,
            ))
        }
        error => mutation_problem_for_fields(error, readable_fields, correlation),
    }
}

fn mutation_problem_for_fields(
    error: MutationError,
    readable_fields: &BTreeSet<String>,
    correlation: &RequestCorrelation,
) -> Response {
    match error {
        MutationError::MembershipPreconditionFailed => membership_precondition_problem(correlation),
        MutationError::ReplayOutsideBoundary => {
            precondition_problem_for(FailedCheck::RowBoundary, correlation)
        }
        MutationError::InvalidTimerWindow {
            at_field,
            not_after_field,
        } if readable_fields.contains(&at_field) && readable_fields.contains(&not_after_field) => {
            crate::correlation::timer_window_response(at_field, not_after_field)
        }
        error => mutation_problem(error),
    }
}

/// An answer that is not a refusal of authority. A code that refuses authority
/// (401, 403, or the 404 that conceals) is built with [`refusal_problem`] so it
/// names its check. A refusal code arriving here is a defect: it is answered
/// unchanged and logged once, and a debug build stops.
fn fixed_problem(code: ProblemCode) -> Response {
    problem_with_detail(code, code.description())
}

fn problem_with_detail(code: ProblemCode, detail: &'static str) -> Response {
    if refuses_authority(code) {
        debug_assert!(false, "a refusal was built without its failed check");
        tracing::error!(
            code = code.code(),
            "a refusal was answered without its failed check"
        );
    }
    build_problem(code, detail)
}

/// A refusal of authority, with the check it failed. The check reaches the
/// operator's counter and log line through the response extensions and never
/// the caller's body.
pub(crate) fn refusal_problem(code: ProblemCode, check: FailedCheck) -> Response {
    crate::correlation::note_refusal(build_problem(code, code.description()), check)
}

/// [`refusal_problem`] with a whole note, so a remedy reaches the log line.
pub(crate) fn refusal_problem_with_note(
    code: ProblemCode,
    note: registry_platform_authcommon::RefusalNote,
) -> Response {
    crate::correlation::attach_refusal_note(build_problem(code, code.description()), note)
}

/// The codes answered as a refusal of authority: every 401 and 403, and the
/// 404 that hides what the caller may see.
fn refuses_authority(code: ProblemCode) -> bool {
    matches!(code.status(), 401 | 403) || code == ProblemCode::ResourceNotFound
}

fn build_problem(code: ProblemCode, detail: &'static str) -> Response {
    let status = StatusCode::from_u16(code.status()).expect("problem catalogue status is valid");
    crate::correlation::problem_response(status, code.title(), detail, code.code())
}

/// Per-entity field-encryption admission. A route that reaches an entity with
/// at least one encrypted field requires usable key state; without it the
/// route answers the field-encryption problem code, while entities without
/// encrypted fields keep serving. Startup refuses to run an encrypted package
/// without a usable key, so this is the in-process boundary that holds even
/// for services assembled outside full startup.
fn field_encryption_refusal(service: &HttpService, entity: &CompiledEntity) -> Option<Response> {
    let encrypted = entity
        .fields
        .values()
        .any(|field| field.encryption.is_some());
    (encrypted && service.field_encryption.is_none()).then(field_encryption_unavailable)
}

#[cfg(test)]
mod batch_admission_tests {
    use super::parse_batch_body;
    use axum::response::IntoResponse as _;
    use serde_json::json;

    #[tokio::test]
    async fn a_patch_item_names_the_replacement_for_the_retired_record_key() {
        let record_id = "00000000-0000-4000-8000-000000000001";
        let item = json!({
            "operation": "patch",
            "recordIdentifier": record_id,
            "ifMatch": "\"etag\"",
            "patch": [{"op": "replace", "path": "/label", "value": "discard this canary"}]
        });
        let refused = json!({"items": [item]});
        let Err(refusal) = parse_batch_body(&serde_json::to_vec(&refused).unwrap(), 1) else {
            panic!("a retired envelope key must be refused");
        };
        let response = refusal.into_response();
        assert_eq!(response.status(), super::StatusCode::BAD_REQUEST);
        let bytes = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["code"], "request.invalid");
        assert_eq!(problem["fieldPath"], "/items/0/recordId");
        assert_eq!(
            problem["detail"],
            "replace recordIdentifier with recordId in the patch item"
        );
        assert!(!problem.to_string().contains(record_id));
        assert!(!problem.to_string().contains("discard this canary"));

        let create = json!({"items": [{"operation": "create", "data": {"recordIdentifier": "domain value"}}]});
        assert!(parse_batch_body(&serde_json::to_vec(&create).unwrap(), 1).is_ok());
    }

    #[test]
    fn correction_context_is_shared_and_validated_before_items_execute() {
        let item = json!({"operation": "create", "data": {"label": "fixture"}});
        let accepted = json!({
            "items": [item.clone()],
            "changeContext": {"kind": "correction", "reasonCode": "verified-source"}
        });
        let parsed = parse_batch_body(&serde_json::to_vec(&accepted).unwrap(), 1).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert!(parsed.change_context.is_some());
        for refused in [
            json!({"items": [item.clone()], "changeContext": null}),
            json!({"items": [item.clone()], "changeContext": {"kind": "correction"}}),
            json!({"items": [item.clone()], "changeContext": {"reasonCode": "x".repeat(65)}}),
            json!({"items": [item.clone()], "changeContext": {"actor": "untrusted"}}),
            json!({"items": [item.clone()], "reasonCode": "unscoped"}),
            json!({"items": [{"operation": "create", "data": {}, "changeContext": {}}]}),
            json!({"items": [item.clone(), item], "changeContext": {}}),
        ] {
            assert!(parse_batch_body(&serde_json::to_vec(&refused).unwrap(), 1).is_err());
        }
        assert!(parse_batch_body(br#"{"items":[],"items":[]}"#, 1).is_err());
    }
}

#[cfg(test)]
mod deployment_response_tests {
    use std::collections::BTreeMap;

    use super::exact_mutation;
    use crate::idempotency::{HeldResponse, PermittedResponseHeader};
    use serde_json::json;

    #[test]
    fn create_locations_preserve_the_configured_deployment_prefix() {
        let held = HeldResponse::from_json(
            201,
            &json!({"created": true}),
            BTreeMap::from([(
                PermittedResponseHeader::Location,
                b"/v1/records/cases/00000000-0000-4000-8000-000000000001".to_vec(),
            )]),
        )
        .unwrap();

        let response = exact_mutation(&held, None, "/registry-a", None);
        assert_eq!(
            response.headers()["location"],
            "/registry-a/v1/records/cases/00000000-0000-4000-8000-000000000001"
        );
    }
}

#[cfg(test)]
mod held_body_encryption_tests {
    use std::collections::BTreeMap;

    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
    use registry_platform_crypto::field_encryption::envelope_member_json;
    use registry_platform_crypto::KeyProviderKind;
    use serde_json::{json, Map, Value};
    use zeroize::Zeroizing;

    use super::exact_mutation;
    use crate::compiler::{compile_project, CompileProfile, MAX_BATCH_ITEMS};
    use crate::contract::{parse_project_json, MAX_ENCRYPTED_FIELD_STRING_CHARACTERS};
    use crate::field_encryption::FieldEncryptionService;
    use crate::history_schema::ENVELOPE_MEMBER_TAG;
    use crate::idempotency::{HeldResponse, PermittedResponseHeader};
    use crate::model::CompiledRegistry;

    const DEK: [u8; 32] = [0x5A; 32];
    const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";
    const OTHER_RECORD_ID: &str = "00000000-0000-4000-8000-000000000002";
    const FIRST_PLAINTEXT: &str = "held-canary-plaintext";
    const SECOND_PLAINTEXT: &str = "held-canary-plaintext-two";

    fn registry(encrypted: bool) -> CompiledRegistry {
        let mut secret = json!({
            "id":"secret","type":"string","maximumLength":MAX_ENCRYPTED_FIELD_STRING_CHARACTERS,
            "classification":"restricted"
        });
        if encrypted {
            secret["encrypted"] = json!(true);
        }
        let source = json!({
            "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
            "project":{"id":"held-encryption","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://held.example.test"},
            "datasets":{"test-dataset": {}},"recordTypes":{"case": {"primaryDataset":"test-dataset","route":"cases","mutationMode":"mutable",
                "fields":[
                    {"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    secret
                ]
            }},
            "accessProfiles":{"caseworker": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"records":[{
                "recordType":"case","rowBoundaries":"unrestricted","operations":["get","list","create","patch"],
                "readableFields":["label","secret"],"writableFields":["label","secret"]
            }]}}}
        });
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring).unwrap()
    }

    fn service() -> FieldEncryptionService {
        FieldEncryptionService::from_data_key(
            "held-encryption".to_owned(),
            1,
            Zeroizing::new(DEK),
            KeyProviderKind::TransitDatakey,
        )
    }

    fn secret_api_name(registry: &CompiledRegistry) -> String {
        registry.entities()["case"]
            .stored_fields
            .iter()
            .find(|field| field.logical.id == "secret")
            .unwrap()
            .logical
            .api_name
            .clone()
    }

    fn sealed_member(service: &FieldEncryptionService, record_id: &str, plaintext: &str) -> Value {
        let envelope = service
            .seal("case", "secret", record_id, plaintext.as_bytes())
            .unwrap();
        envelope_member_json(&envelope)
    }

    fn single_record_body(secret_key: &str, member: Value) -> Value {
        let mut domain_data = Map::new();
        domain_data.insert("label".to_owned(), json!("visible"));
        domain_data.insert(secret_key.to_owned(), member);
        json!({
            "data": {
                "recordId": RECORD_ID,
                "revisionId": "1",
                "domainData": domain_data
            },
            "meta": {"registryId": "held-encryption"}
        })
    }

    /// The stored cache row holds the tagged envelope member, never plaintext.
    fn assert_stays_sealed(held: &HeldResponse, plaintexts: &[&str]) {
        let stored = String::from_utf8_lossy(held.body());
        assert!(stored.contains(ENVELOPE_MEMBER_TAG));
        for plaintext in plaintexts {
            assert!(!stored.contains(plaintext));
        }
    }

    /// The replay gate re-derives exactly the stored bytes from the parsed
    /// body, so a sealed envelope member must survive that canonical round
    /// trip for a replay to serve at all.
    fn assert_replay_canonical(held: &HeldResponse) {
        let parsed = parse_json_strict(held.body()).unwrap();
        assert_eq!(canonicalize_json(&parsed).unwrap(), held.body());
    }

    #[tokio::test]
    async fn single_record_body_opens_once_at_the_serve_edge() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let service = service();
        let secret_key = secret_api_name(&registry);
        let held = HeldResponse::from_json(
            201,
            &single_record_body(
                &secret_key,
                sealed_member(&service, RECORD_ID, FIRST_PLAINTEXT),
            ),
            BTreeMap::new(),
        )
        .unwrap();
        assert_stays_sealed(&held, &[FIRST_PLAINTEXT]);
        assert_replay_canonical(&held);

        let response = exact_mutation(&held, Some(entity), "", Some(&service));
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let served = parse_json_strict(&bytes).unwrap();
        assert_eq!(served["data"]["recordId"], json!(RECORD_ID));
        assert_eq!(served["data"]["domainData"]["label"], json!("visible"));
        assert_eq!(
            served["data"]["domainData"][&secret_key],
            json!(FIRST_PLAINTEXT)
        );

        // Serving opened a copy: the held body a replay will read from the
        // cache still holds the sealed member.
        assert_stays_sealed(&held, &[FIRST_PLAINTEXT]);
    }

    #[tokio::test]
    async fn batch_body_opens_each_item_and_positions_stay_outside_the_members() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let service = service();
        let secret_key = secret_api_name(&registry);
        let mut first = Map::new();
        first.insert(
            secret_key.clone(),
            sealed_member(&service, RECORD_ID, FIRST_PLAINTEXT),
        );
        let mut second = Map::new();
        second.insert(
            secret_key.clone(),
            sealed_member(&service, OTHER_RECORD_ID, SECOND_PLAINTEXT),
        );
        let snapshot = format!("sha256:{}", "0".repeat(64));
        let body = json!({
            "snapshot": snapshot,
            "results": [
                {"operation": "create", "record": {"recordId": RECORD_ID,
                 "revisionId": "3", "domainData": first}, "etag": "\"etag-one\""},
                {"operation": "patch", "record": {"recordId": OTHER_RECORD_ID,
                 "revisionId": "4", "domainData": second}, "etag": "\"etag-two\""}
            ]
        });
        let held = HeldResponse::from_json(200, &body, BTreeMap::new()).unwrap();
        assert_stays_sealed(&held, &[FIRST_PLAINTEXT, SECOND_PLAINTEXT]);
        assert_replay_canonical(&held);

        let response = exact_mutation(&held, Some(entity), "", Some(&service));
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let served = parse_json_strict(&bytes).unwrap();
        // Erasure reaches the held answer through the snapshot. Its Record
        // positions also survive opening unchanged.
        assert_eq!(served["snapshot"], json!(snapshot));
        assert_eq!(served["results"][0]["record"]["recordId"], json!(RECORD_ID));
        assert_eq!(served["results"][0]["record"]["revisionId"], json!("3"));
        assert_eq!(
            served["results"][1]["record"]["recordId"],
            json!(OTHER_RECORD_ID)
        );
        assert_eq!(served["results"][1]["record"]["revisionId"], json!("4"));
        assert_eq!(
            served["results"][0]["record"]["domainData"][&secret_key],
            json!(FIRST_PLAINTEXT)
        );
        assert_eq!(
            served["results"][1]["record"]["domainData"][&secret_key],
            json!(SECOND_PLAINTEXT)
        );
    }

    #[tokio::test]
    async fn batch_cache_budget_accounts_for_envelope_expansion() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let service = service();
        let secret_key = secret_api_name(&registry);
        let plaintext = "x".repeat(MAX_ENCRYPTED_FIELD_STRING_CHARACTERS as usize);
        let results = (1..=MAX_BATCH_ITEMS)
            .map(|position| {
                let record_id = format!("00000000-0000-4000-8000-{position:012}");
                json!({
                    "operation": "patch",
                    "record": {
                        "recordId": record_id,
                        "revisionId": "2",
                        "domainData": {
                            secret_key.clone(): sealed_member(&service, &record_id, &plaintext),
                        },
                    },
                    "etag": format!("\"etag-{position}\""),
                })
            })
            .collect::<Vec<_>>();
        let body = json!({
            "snapshot": format!("sha256:{}", "0".repeat(64)),
            "results": results,
        });

        let held = HeldResponse::from_json(200, &body, BTreeMap::new()).unwrap();
        assert!(held.body().len() > 2 * 1024 * 1024);
        assert!(held.body().len() < 3 * 1024 * 1024);
        assert!(!String::from_utf8_lossy(held.body()).contains(&plaintext));

        let response = exact_mutation(&held, Some(entity), "", Some(&service));
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        assert!(bytes.len() < 2 * 1024 * 1024);
        let served = parse_json_strict(&bytes).unwrap();
        assert_eq!(
            served["results"].as_array().unwrap().len(),
            usize::from(MAX_BATCH_ITEMS)
        );
        assert_eq!(
            served["results"][0]["record"]["domainData"][&secret_key],
            plaintext
        );
        assert_eq!(
            served["results"][usize::from(MAX_BATCH_ITEMS) - 1]["record"]["domainData"]
                [&secret_key],
            plaintext
        );
    }

    #[test]
    fn expanded_cache_budget_remains_bounded() {
        let oversized = json!({"data": "x".repeat(3 * 1024 * 1024)});
        assert!(HeldResponse::from_json(200, &oversized, BTreeMap::new()).is_err());
    }

    #[tokio::test]
    async fn body_without_domain_data_passes_through_without_key_state() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let held = HeldResponse::from_json(
            200,
            &json!({"actionResult": {"recorded": true}}),
            BTreeMap::new(),
        )
        .unwrap();
        let response = exact_mutation(&held, Some(entity), "", None);
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(bytes.as_ref(), held.body());
    }

    #[tokio::test]
    async fn entity_without_encrypted_fields_never_touches_key_state() {
        let registry = registry(false);
        let entity = &registry.entities()["case"];
        let held = HeldResponse::from_json(
            200,
            &single_record_body("secret", json!(FIRST_PLAINTEXT)),
            BTreeMap::new(),
        )
        .unwrap();
        let response = exact_mutation(&held, Some(entity), "", None);
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(bytes.as_ref(), held.body());
    }

    #[tokio::test]
    async fn sealed_member_without_key_state_fails_closed_value_free() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let service = service();
        let secret_key = secret_api_name(&registry);
        let held = HeldResponse::from_json(
            201,
            &single_record_body(
                &secret_key,
                sealed_member(&service, RECORD_ID, FIRST_PLAINTEXT),
            ),
            BTreeMap::new(),
        )
        .unwrap();
        let response = exact_mutation(&held, Some(entity), "", None);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let problem = parse_json_strict(&bytes).unwrap();
        assert_eq!(
            problem["code"],
            json!("runtime.field-encryption.unavailable")
        );
        assert!(!bytes
            .windows(FIRST_PLAINTEXT.len())
            .any(|window| window == FIRST_PLAINTEXT.as_bytes()));
    }

    #[tokio::test]
    async fn tampered_or_malformed_members_fail_closed_value_free() {
        let registry = registry(true);
        let entity = &registry.entities()["case"];
        let service = service();
        let secret_key = secret_api_name(&registry);
        // An envelope sealed for another record fails its AAD bind at the
        // serve edge, and a member that is not the tagged envelope shape
        // fails the same way.
        for member in [
            sealed_member(&service, OTHER_RECORD_ID, FIRST_PLAINTEXT),
            json!({ENVELOPE_MEMBER_TAG: "not base64!"}),
            json!("bare plaintext"),
        ] {
            let held = HeldResponse::from_json(
                201,
                &single_record_body(&secret_key, member),
                BTreeMap::from([(PermittedResponseHeader::Etag, b"\"etag\"".to_vec())]),
            )
            .unwrap();
            let response = exact_mutation(&held, Some(entity), "", Some(&service));
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let problem = parse_json_strict(&bytes).unwrap();
            assert_eq!(
                problem["code"],
                json!("runtime.field-encryption.unavailable")
            );
            assert!(!String::from_utf8_lossy(&bytes).contains(FIRST_PLAINTEXT));
        }
    }
}

#[cfg(test)]
mod native_handler_problem_tests {
    use super::mutation_problem;
    use crate::action_handler::ActionHandlerError;
    use crate::mutation::MutationError;
    use axum::body::to_bytes;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn native_function_faults_keep_the_fixed_handler_problem_without_internal_details() {
        for kind in [
            ActionHandlerError::Source,
            ActionHandlerError::Entrypoint,
            ActionHandlerError::Execution,
            ActionHandlerError::Result,
            ActionHandlerError::Ceiling,
            ActionHandlerError::Resource,
        ] {
            let response = mutation_problem(MutationError::ActionHandlerFailure(kind));
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["code"], "action.handler-failed");
            assert_eq!(
                body["detail"],
                "The action handler could not produce an accepted result."
            );
            assert!(!String::from_utf8_lossy(&bytes).contains(kind.code()));
        }
        for (kind, status) in [
            (ActionHandlerError::Input, StatusCode::BAD_REQUEST),
            (
                ActionHandlerError::Evidence,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ActionHandlerError::Deadline,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            assert_eq!(
                mutation_problem(MutationError::ActionHandlerFailure(kind)).status(),
                status
            );
        }
    }
}

#[cfg(test)]
mod temporal_instant_tests {
    use super::{current_temporal_instant, normalize_history_valid_at};
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use serde_json::json;
    use time::macros::datetime;

    fn registry(boundary_type: &str) -> crate::CompiledRegistry {
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "licences", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://licences.example.test", "timezone": "Asia/Colombo"},
            "datasets": {"licences": {}},
            "recordTypes": {"licence": { "primaryDataset": "licences", "route": "licences", "mutationMode": "mutable",
                "fields": [
                    {"id": "holder", "type": "string", "maximumLength": 32, "required": true, "classification": "internal"},
                    {"id": "valid-from", "type": boundary_type, "required": true, "classification": "internal"},
                    {"id": "valid-to", "type": boundary_type, "classification": "internal"}
                ],
                "temporal": {"startField": "valid-from", "endField": "valid-to"}
            }},
            "accessProfiles": {"reader": { "default": true, "principalClaim": "principal", "requiredScopes": "unrestricted",
                "permissions": {"records": [{
                    "recordType": "licence", "operations": ["list"],
                    "readableFields": ["holder", "valid-from", "valid-to"],
                    "rowBoundaries": "unrestricted"
                }]}
            }}
        });
        let project = parse_project_json(&serde_json::to_vec(&source).expect("JSON"))
            .expect("project parses");
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles")
    }

    #[test]
    fn a_colombo_registry_at_23_30_utc_reads_tomorrow_as_current() {
        let registry = registry("date");
        let entity = &registry.entities()["licence"];
        assert_eq!(
            current_temporal_instant(&registry, entity, datetime!(2026-10-30 23:30 UTC))
                .expect("a date interval answers a local date"),
            "2026-10-31"
        );
        assert_eq!(
            current_temporal_instant(&registry, entity, datetime!(2026-10-30 18:29:59 UTC))
                .expect("a date interval answers a local date"),
            "2026-10-30",
            "Colombo changes date at local midnight, 18:30 UTC"
        );
    }

    #[test]
    fn a_timestamp_interval_reads_the_current_instant() {
        let registry = registry("timestamp");
        let entity = &registry.entities()["licence"];
        assert_eq!(
            current_temporal_instant(&registry, entity, datetime!(2026-10-30 23:30 UTC))
                .expect("a timestamp interval answers the instant"),
            "2026-10-30T23:30:00Z"
        );
    }

    #[test]
    fn as_of_follows_the_valid_at_rule_by_interval_type() {
        let dates = registry("date");
        let entity = &dates.entities()["licence"];
        assert_eq!(
            normalize_history_valid_at(entity, "2026-06-05"),
            Ok("2026-06-05".to_owned())
        );
        assert!(normalize_history_valid_at(entity, "2026-06-05T00:00:00Z").is_err());
        let instants = registry("timestamp");
        let entity = &instants.entities()["licence"];
        assert!(normalize_history_valid_at(entity, "2026-06-05").is_err());
        assert!(normalize_history_valid_at(entity, "2026-06-05T00:00:00+05:30").is_err());
    }
}

#[cfg(test)]
mod refusal_check_tests {
    use super::*;
    use registry_platform_authcommon::RefusalNote;

    #[tokio::test]
    async fn stated_record_read_refusal_keeps_only_admitted_attribution() {
        check_stated_refusal(Operation::Get).await;
    }

    #[tokio::test]
    async fn stated_revision_refusal_keeps_only_admitted_attribution() {
        check_stated_refusal(Operation::Revisions).await;
    }

    async fn check_stated_refusal(operation: Operation) {
        use crate::acting_for::ACTING_FOR_HEADER;
        use crate::audit::{direct_call_context_tests::refusal_service, test_support};
        use crate::contract::{ActingForSource, ActorKindSource};
        use crate::postgres::ExpectedRegistryIdentity;
        use registry_platform_audit::AuditProfile;
        use registry_platform_oidc::ActorKind;
        use tower::ServiceExt as _;

        let mut project = crate::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/guardian-for-child/registry.yaml"
        ))
        .unwrap();
        let profile = project
            .access_profiles
            .iter_mut()
            .find(|p| p.id == "guardian")
            .unwrap();
        profile.actor_kind = Some(ActorKindSource::Service);
        profile.requester_clients = ["client".to_owned()].into();
        for grant in &mut profile.permissions.entities {
            grant.acting_for = Some(ActingForSource {
                source_label: format!("read-{}", grant.entity),
            });
        }
        profile.permissions.actions[0].acting_for = Some(ActingForSource {
            source_label: "filing".into(),
        });
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let claims = VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            ["registry:guardianship:act".to_owned()].into(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(ActorKind::Service),
            Some("client".into()),
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let identity = ExpectedRegistryIdentity {
            package_id: "test".into(),
            database_id: "test".into(),
            package_digest: "package-digest".into(),
            activation_id: Uuid::new_v4().to_string(),
            schema_fingerprint: "schema-fingerprint".into(),
        };
        let (audit, capture) = test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap(),
        );
        let service = refusal_service(Arc::new(registry), &identity, &audit);
        let party = Uuid::from_u128(42);
        let route = service
            .registry
            .routes()
            .routes
            .iter()
            .find(|route| route.entity_id == "enrolment" && route.operation == operation)
            .unwrap()
            .clone();
        let operation_id = route.id.clone();
        // Exercise the refusal handoff with a fitted grant independently of route availability.
        let refuse =
            move |headers: HeaderMap,
                  Extension(admitted): Extension<bool>,
                  Extension(correlation): Extension<RequestCorrelation>| async move {
                let entity = &service.registry.entities()["enrolment"];
                let grant = &entity.access_profiles["guardian"];
                let mut surface = AuthorizedSurface {
                    route: &route,
                    entity,
                    response_entity: entity,
                    context: AuthorizedRequestContext::new(
                        claims.principal().map(str::to_owned),
                        None,
                        grant.id.clone(),
                        check_profile_claims(grant, &claims).unwrap(),
                    )
                    .with_audit_context(&claims),
                    readable_fields: grant.readable_fields.iter().cloned().collect(),
                    read_path: None,
                    admitted_profiles: vec![grant.id.clone()],
                };
                if admitted {
                    assert!(acting_for::bind_record_acting_for(
                        &service.registry,
                        &mut surface,
                        &claims,
                        &headers
                    )
                    .is_ok());
                }
                if operation == Operation::Revisions {
                    audited_revision_refusal(
                        service.revisions.as_deref().unwrap(),
                        &route,
                        &surface,
                        None,
                        invalid_query(),
                        &correlation,
                    )
                    .await
                } else {
                    audited_read_refusal(
                        &service,
                        &route,
                        &surface,
                        None,
                        invalid_query(),
                        &correlation,
                    )
                    .await
                }
            };
        let app = Router::new()
            .route("/", get(refuse))
            .route_layer(middleware::from_fn(acting_for::enforce_acting_for_header));
        let hasher = audit.profile().key_hasher();
        let scope = &identity.activation_id;
        let reference =
            |class: &str, value: &str| hasher.audit_reference_hash(class, scope, value).unwrap();
        for (index, (admitted, run)) in [(false, true), (true, false), (true, true)]
            .into_iter()
            .enumerate()
        {
            let correlation = RequestCorrelation::breg_created();
            let mut request = axum::http::Request::get("/")
                .extension(correlation.clone())
                .extension(admitted)
                .header(ACTING_FOR_HEADER, party.to_string())
                .header(ACTING_FOR_ACTOR_HEADER, "actor");
            if run {
                request = request
                    .header("registry-run-id", "run-id")
                    .header("registry-run-step", "lookup")
                    .header("registry-run-attempt", "2");
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["code"],
                "query.invalid"
            );
            let entries = capture.entries();
            assert_eq!(entries.len(), index + 1);
            let entry = &entries[index];
            assert_eq!(entry["phase"], "response");
            let mut expected = json!({
                "phase": "refusal", "method": "GET", "operationId": operation_id,
                "requestId": correlation.request_id().to_string(), "traceId": correlation.trace_id().as_str(),
                "activationId": scope, "selectedAccessProfile": "guardian", "purposePresent": false,
                "principalReference": reference("breg-principal-v1", "service"),
                "clientReference": reference("breg-client-v1", "client"),
            });
            if admitted {
                expected["basis"] = json!("service-stated");
                expected["actingForReference"] =
                    json!(crate::audit::acting_for_reference(&hasher, scope, party).unwrap());
                expected["actorReference"] = json!(reference("breg-actor-v1", "actor"));
                expected["sourceLabel"] = json!("read-enrolment");
                if run {
                    expected["runReference"] = json!(reference("breg-run-v1", "run-id"));
                    expected["runStep"] = json!("lookup");
                    expected["runAttempt"] = json!(2);
                }
            }
            assert!(entry["record"] == expected);
        }
    }

    #[tokio::test]
    async fn a_direct_reference_conflict_keeps_its_opaque_problem() {
        let response = mutation_problem(MutationError::Conflict);
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(noted(&response), None);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let problem: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["code"], "mutation.conflict");
        assert!(problem.get("fieldPath").is_none());
    }

    fn noted(response: &Response) -> Option<FailedCheck> {
        response
            .extensions()
            .get::<RefusalNote>()
            .map(|note| note.check)
    }

    #[test]
    fn a_concealed_answer_carries_its_check_and_an_unknown_route_carries_none() {
        let hidden = concealed(FailedCheck::Visibility);
        assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
        assert_eq!(noted(&hidden), Some(FailedCheck::Visibility));
        let unknown = unknown_route();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(noted(&unknown), None);
    }

    /// The codes answered as a refusal of authority, read from the catalogue
    /// so a code added later is covered.
    fn refusal_codes() -> Vec<ProblemCode> {
        ProblemCode::ALL
            .iter()
            .copied()
            .filter(|code| refuses_authority(*code))
            .collect()
    }

    /// Every code answered as a 401, a 403 or the concealing 404 is built with
    /// its check, and building one without the check is a defect.
    #[test]
    fn every_refusal_code_is_built_with_its_check() {
        let refusals = refusal_codes();
        for status in [401, 403, 404] {
            assert!(
                refusals.iter().any(|code| code.status() == status),
                "the catalogue lists a {status} refusal"
            );
        }
        for code in ProblemCode::ALL {
            let status = code.status();
            if matches!(status, 401 | 403) {
                assert!(refusals.contains(code), "{} is a refusal", code.code());
            }
        }
        for code in refusals {
            let response = refusal_problem(code, FailedCheck::Visibility);
            assert_eq!(response.status().as_u16(), code.status());
            assert_eq!(noted(&response), Some(FailedCheck::Visibility));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_refusal_code_without_its_check_stops_a_debug_build() {
        let refusals = refusal_codes();
        assert!(!refusals.is_empty());
        for code in refusals {
            let outcome = std::panic::catch_unwind(|| fixed_problem(code));
            assert!(
                outcome.is_err(),
                "{} was built without a check",
                code.code()
            );
        }
    }

    #[test]
    fn a_mutation_refusal_names_the_check_and_a_plain_failure_names_none() {
        for (error, check) in [
            (
                MutationError::AuthorizationRefused(FailedCheck::Operation),
                FailedCheck::Operation,
            ),
            (
                MutationError::AuthorizationRefused(FailedCheck::TaskGrantScope),
                FailedCheck::TaskGrantScope,
            ),
            (
                MutationError::AuthorizationRefused(FailedCheck::Ownership),
                FailedCheck::Ownership,
            ),
            (
                MutationError::WriteOutsideBoundary,
                FailedCheck::RowBoundary,
            ),
            (
                MutationError::MembershipWriteOutsideBoundary,
                FailedCheck::Membership,
            ),
            (
                MutationError::FieldGuardFailed {
                    input: "input".to_owned(),
                },
                FailedCheck::ActionGuard,
            ),
        ] {
            let response = mutation_problem(error);
            assert_eq!(noted(&response), Some(check));
        }
        for error in [
            MutationError::PreconditionFailed,
            MutationError::MembershipPreconditionFailed,
            MutationError::Conflict,
            MutationError::Unavailable,
        ] {
            assert_eq!(noted(&mutation_problem(error)), None);
        }
        assert_eq!(
            noted(&mutation_problem(MutationError::WriteOutsideBoundary)).map(FailedCheck::as_str),
            Some("row-boundary")
        );
    }

    #[test]
    fn a_route_refusal_keeps_the_audit_reason_beside_the_check() {
        let refusal = RouteRefusal::surface(FailedCheck::AccessProfile);
        assert_eq!(refusal.reason, ReadRefusalReason::SurfaceUnavailable);
        assert_eq!(refusal.check, FailedCheck::AccessProfile);
        let overreach = RouteRefusal::select_overreach();
        assert_eq!(overreach.reason, ReadRefusalReason::SelectOverreach);
        assert_eq!(overreach.check, FailedCheck::Disclosure);
        let admission = RouteRefusal::admission(ClaimRefusal::new(
            "task_grant_expired",
            FailedCheck::TaskGrantExpired,
        ));
        assert_eq!(admission.reason, ReadRefusalReason::ProfileAdmission);
        assert_eq!(admission.check, FailedCheck::TaskGrantExpired);
    }

    #[test]
    fn lookup_body_parsing_locates_only_fixed_members() {
        for (case, body, expected) in [
            ("non-JSON", br#"{"selector":"by-code""#.as_slice(), None),
            ("non-object JSON", br#"["by-code"]"#.as_slice(), None),
            (
                "missing selector",
                br#"{}"#.as_slice(),
                Some(RequestLocation::lookup_selector()),
            ),
            (
                "empty selector",
                br#"{"selector":""}"#.as_slice(),
                Some(RequestLocation::lookup_selector()),
            ),
            (
                "wrong selector type",
                br#"{"selector":123}"#.as_slice(),
                Some(RequestLocation::lookup_selector()),
            ),
            (
                "wrong values type",
                br#"{"selector":"by-code","values":["x"]}"#.as_slice(),
                Some(RequestLocation::lookup_values()),
            ),
            (
                "null values",
                br#"{"selector":"by-code","values":null}"#.as_slice(),
                Some(RequestLocation::lookup_values()),
            ),
            (
                "extra top-level member with values",
                br#"{"selector":"by-code","values":{"code":"1"},"extra":true}"#.as_slice(),
                None,
            ),
            (
                "extra top-level member without values",
                br#"{"selector":"by-code","extra":true}"#.as_slice(),
                None,
            ),
        ] {
            let error = parse_lookup_body(body)
                .err()
                .expect("malformed lookup body must be rejected");
            assert_eq!(error, expected, "{case}");
        }
    }

    #[test]
    fn admission_profile_parsing_locates_invalid_or_duplicate_access_profile() {
        for (case, query, expected) in [
            ("absent", None, None),
            ("single", Some("accessProfile=reader"), Some("reader")),
            (
                "with other param",
                Some("accessProfile=reader&limit=10"),
                Some("reader"),
            ),
        ] {
            assert_eq!(
                retired_page_admission_profile(query),
                Ok(expected.map(str::to_owned)),
                "{case}"
            );
        }
        let assert_err = |case: &str, query: &str, expected: QueryParseError| {
            assert_eq!(
                retired_page_admission_profile(Some(query)),
                Err(expected),
                "{case}"
            );
            assert_eq!(
                QueryOptions::for_admission(Some(query)).err(),
                Some(expected),
                "{case}: for_admission"
            );
        };
        for (case, query) in [
            ("duplicate", "accessProfile=reader&accessProfile=other"),
            (
                "encoded duplicate",
                "accessProfile=reader&%61ccessProfile=other",
            ),
            ("missing value", "accessProfile"),
            ("empty value", "accessProfile="),
            ("malformed encoding", "accessProfile=%ff"),
            ("invalid identifier", "accessProfile=badProfile"),
        ] {
            assert_err(case, query, QueryParseError::InvalidAt("accessProfile"));
        }
        let oversized = format!("accessProfile={}", "a".repeat(MAX_RAW_QUERY_BYTES));
        assert_err("oversized", &oversized, QueryParseError::Invalid);
    }
}
