// SPDX-License-Identifier: Apache-2.0

//! Durable, caller-driven ingestion runs behind the authenticated API.
//!
//! One run binds the active package revision, schema fingerprint, entity,
//! selected access profile, create-or-patch operation, input digest, chunking
//! algorithm, and announced counts at creation. The caller then submits
//! exactly the next chunk; every operation re-authorizes against the compiled
//! batch route the run drives, so possession of a run id grants nothing and
//! unknown or other-caller runs answer as not found. There is no server
//! worker: the protocol is synchronous and caller-driven, and the server
//! derives each chunk attempt key from the run binding, so no
//! `Idempotency-Key` is accepted on these routes.

use super::*;
use crate::ingestion_artifacts::MAXIMUM_JAVASCRIPT_SAFE_INTEGER;
use crate::postgres::{
    IngestionChunkSubmitInput, IngestionRunCreateInput, IngestionRunListQuery,
    IngestionServiceError,
};
use crate::problem_location::IngestionMember;

/// The create-run document is a small fixed-shape binding, not a bulk input:
/// the source bytes stay with the caller and only digests travel.
const MAX_RUN_DOCUMENT_BYTES: usize = 4 * 1024;

/// One compiled batch route every run of an entity is bound to, layered as a
/// request extension exactly like the attachment routes bind their base.
#[derive(Clone)]
struct IngestionRoute {
    base: CompiledRoute,
}

/// Bind the ingestion-run routes of every batch-driven or import-driven
/// entity. The compiled bulk route is resolved through the same lookup the
/// client-side import plan uses, so a run and a direct batch submission of the
/// same bytes authorize against the same operation, and an `import` grant
/// authorizes against its own route, which nothing else mounts.
pub(super) fn routes(service: &HttpService) -> Router<Arc<HttpService>> {
    let mut app = Router::new();
    if service.mutations.is_none() {
        return app;
    }
    for entity in service.registry.entities().values() {
        if entity.batch.is_none() {
            continue;
        }
        // Every profile that grants the bulk operation resolves the same
        // compiled route, so the first hit is the route the runs drive. The
        // compiler refuses `batch` beside `import` on one entity.
        let Some(base) = entity
            .access_profiles
            .keys()
            .filter_map(|profile_id| {
                crate::data::ingestion_route(&service.registry, &entity.id, profile_id)
            })
            .next()
        else {
            continue;
        };
        let binding = IngestionRoute { base: base.clone() };
        let root = format!("/v1/records/{}/ingestion-runs", entity.route);
        app = app
            .route(
                &root,
                post(create_run)
                    .get(list_runs)
                    .layer(Extension(binding.clone())),
            )
            .route(
                &format!("{root}/{{run_id}}"),
                get(read_run).layer(Extension(binding.clone())),
            )
            .route(
                &format!("{root}/{{run_id}}/chunks"),
                post(submit_chunk).layer(Extension(binding.clone())),
            )
            .route(
                &format!("{root}/{{run_id}}/cancel"),
                post(cancel_run).layer(Extension(binding.clone())),
            )
            .route(
                &format!("{root}/{{run_id}}/chunks/{{chunk_index}}/receipt"),
                get(chunk_receipt).layer(Extension(binding)),
            );
    }
    app
}

async fn admit_ingestion<'a>(
    service: &'a HttpService,
    mutations: &crate::postgres::PostgresRecordMutationService,
    route: &'a CompiledRoute,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
    headers: &HeaderMap,
    correlation: &RequestCorrelation,
) -> Result<AuthorizedSurface<'a>, Response> {
    // A Batch grant can accept a statement for Batch itself, never for a durable run.
    if headers.contains_key(ACTING_FOR_ACTOR_HEADER) {
        return Err(audited_mutation_refusal_response(
            mutations,
            route,
            options,
            claims,
            None,
            correlation,
            fixed_problem(ProblemCode::RequestActingForStatementNotAccepted),
        )
        .await);
    }
    let mut surface = match authorize_route_with_reason(service, route, claims, options) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return Err(crate::correlation::ambiguous_access_profile_response(
                profiles,
            ));
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return Err(audited_mutation_admission_refusal(
                mutations,
                route,
                options,
                claims,
                None,
                correlation,
                refusal.check,
            )
            .await);
        }
    };
    if route.operation == Operation::Import {
        super::acting_for::mark_acting_for_handled();
        match crate::acting_for::parse_acting_for_header(headers) {
            Ok(None) => {}
            Ok(Some(party)) => {
                let refused_context = surface.context.clone().with_acting_for(Some(party));
                return Err(audited_mutation_refusal(
                    mutations,
                    route,
                    &refused_context,
                    None,
                    super::acting_for::acting_for_not_applicable(),
                    correlation,
                )
                .await);
            }
            Err(crate::acting_for::ActingForHeaderError::Invalid) => {
                return Err(audited_mutation_refusal(
                    mutations,
                    route,
                    &surface.context,
                    None,
                    super::acting_for::acting_for_invalid(),
                    correlation,
                )
                .await);
            }
        }
    } else if let Err(error) =
        super::acting_for::bind_record_acting_for(&service.registry, &mut surface, claims, headers)
    {
        let refused_context = surface
            .context
            .clone()
            .with_acting_for(super::acting_for::acting_for_binding_party(&error));
        return Err(audited_mutation_refusal(
            mutations,
            route,
            &refused_context,
            None,
            super::acting_for::acting_for_binding_problem(&error),
            correlation,
        )
        .await);
    }
    if let Err(refusal) =
        validate_ingestion_access_reason(route.operation, &mut surface.context, headers)
    {
        return Err(audited_mutation_refusal(
            mutations,
            route,
            &surface.context,
            None,
            access_binding_refusal(refusal),
            correlation,
        )
        .await);
    }
    Ok(surface)
}

fn validate_ingestion_access_reason(
    bulk: Operation,
    context: &mut AuthorizedRequestContext,
    headers: &HeaderMap,
) -> Result<(), context::AccessBindingRefusal> {
    // Import grants cannot require a reason and do not supply one for
    // reference probes. Batch validates it without retaining the text.
    if bulk == Operation::Batch {
        drop(context.validate_access_reason(headers)?);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn create_run(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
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
            &binding.base,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &options,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    if headers.contains_key("idempotency-key") {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_idempotency_key(),
            &correlation,
        )
        .await;
    }
    if !single_content_type(&headers, "application/json") {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    let Ok(body) = bounded_body_to(body, MAX_RUN_DOCUMENT_BYTES).await else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let input = match parse_create_run_body(&body, &binding.base.entity_id) {
        Ok(input) => input,
        Err(location) => {
            return audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                location
                    .as_ref()
                    .map_or_else(invalid_request, invalid_request_at),
                &correlation,
            )
            .await
        }
    };
    match mutations
        .create_ingestion_run(&surface.context, &correlation, input)
        .await
    {
        Ok(run) => ingestion_response(StatusCode::CREATED, json!({ "run": run })),
        // A refusal after the ingestion request entry is already answered in
        // the ingestion schema; any other refusal owes the journal its
        // single refusal entry here, so an audit outage gates it.
        Err(refusal) if refusal.answered => ingestion_problem(refusal.error),
        Err(refusal) => {
            audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                ingestion_problem(refusal.error),
                &correlation,
            )
            .await
        }
    }
}

async fn list_runs(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let admission = match ingestion_list_admission_options(raw_query.as_deref()) {
        Ok(options) => options,
        Err(()) => {
            return audited_mutation_admission_refusal(
                mutations,
                &binding.base,
                &QueryOptions::default(),
                &claims,
                None,
                &correlation,
                FailedCheck::AccessProfile,
            )
            .await;
        }
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &admission,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    let query = match parse_list_query(raw_query.as_deref()) {
        Ok(query) => query,
        Err(QueryParseError::InvalidAt("after")) => {
            return invalid_query_at_with_detail(
                "query",
                "An ingestion run listing takes `cursor` for its keyset cursor; `after` is not accepted.",
            );
        }
        Err(QueryParseError::Invalid) => return invalid_query_at("query"),
        Err(error) => return error.problem(),
    };
    match mutations
        .list_ingestion_runs(
            &surface.context,
            IngestionRunListQuery {
                entity_id: binding.base.entity_id.clone(),
                status: query.status,
                input_digest: query.input_digest,
                after_run_id: query.after_run_id,
                limit: query.limit,
            },
        )
        .await
    {
        Ok(page) => ingestion_response(StatusCode::OK, page),
        Err(error) => ingestion_problem(error),
    }
}

async fn read_run(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(path): Path<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &binding.base,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &options,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    let Some(run_id) = path_run_id(&path) else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    match mutations
        .read_ingestion_run(&surface.context, &binding.base.entity_id, run_id)
        .await
    {
        Ok(run) => ingestion_response(StatusCode::OK, json!({ "run": run })),
        Err(error) => ingestion_problem(error),
    }
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn cancel_run(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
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
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &binding.base,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &options,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    if headers.contains_key("idempotency-key") {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_idempotency_key(),
            &correlation,
        )
        .await;
    }
    if headers.contains_key(CONTENT_TYPE) {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    if !body_is_empty(body).await {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    }
    let Some(run_id) = path_run_id(&path) else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    match mutations
        .cancel_ingestion_run(
            &surface.context,
            &correlation,
            &binding.base.entity_id,
            run_id,
        )
        .await
    {
        Ok(run) => ingestion_response(StatusCode::OK, json!({ "run": run })),
        // A refusal after the ingestion request entry is already answered in
        // the ingestion schema; any other refusal owes the journal its
        // single refusal entry here, so an audit outage gates it.
        Err(refusal) if refusal.answered => ingestion_problem(refusal.error),
        Err(refusal) => {
            audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                ingestion_problem(refusal.error),
                &correlation,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)] // Axum extractors are the HTTP contract.
async fn submit_chunk(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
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
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &binding.base,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &options,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    // The chunk items are the batch items of the compiled route, so the
    // entity must carry a batch surface at all.
    if surface.entity.batch.is_none() {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    }
    if headers.contains_key("idempotency-key") {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_idempotency_key(),
            &correlation,
        )
        .await;
    }
    if !single_content_type(&headers, "application/json") {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            unsupported_media_type(),
            &correlation,
        )
        .await;
    }
    // The body is bounded by the stable protocol ceilings, never the current
    // package's batch limits: an exact replay of a chunk a previous package
    // admitted must still reach the service, which enforces the run's own
    // stored bounds. The ceiling is the batch byte ceiling plus the chunk
    // envelope's own members, so a chunk whose canonical batch body sits
    // exactly at the batch ceiling is read, not refused before parsing.
    let Ok(body) = bounded_body_to(
        body,
        crate::compiler::INGESTION_CHUNK_REQUEST_CEILING as usize,
    )
    .await
    else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            invalid_request(),
            &correlation,
        )
        .await;
    };
    let parsed = match parse_chunk_body(&body, usize::from(crate::compiler::MAX_BATCH_ITEMS)) {
        Ok(parsed) => parsed,
        Err(location) => {
            return audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                location
                    .as_ref()
                    .map_or_else(invalid_request, invalid_request_at),
                &correlation,
            )
            .await
        }
    };
    let Some(run_id) = path_run_id(&path) else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    match mutations
        .submit_ingestion_chunk(
            &surface.context,
            &correlation,
            IngestionChunkSubmitInput {
                run_id,
                entity_id: binding.base.entity_id.clone(),
                chunk_index: parsed.chunk_index,
                items: parsed.items,
                digest: parsed.digest,
                prefix_digest: parsed.prefix_digest,
            },
        )
        .await
    {
        Ok(answer) => ingestion_response(StatusCode::OK, answer),
        // A refusal after the ingestion request entry is already answered in
        // the ingestion schema; any other refusal owes the journal its
        // single refusal entry here, so an audit outage gates it.
        Err(refusal) if refusal.answered => ingestion_chunk_problem(
            refusal.error,
            &service,
            &claims,
            &binding.base.entity_id,
            &surface.readable_fields,
        ),
        Err(refusal) => {
            audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                ingestion_chunk_problem(
                    refusal.error,
                    &service,
                    &claims,
                    &binding.base.entity_id,
                    &surface.readable_fields,
                ),
                &correlation,
            )
            .await
        }
    }
}

async fn chunk_receipt(
    State(service): State<Arc<HttpService>>,
    Extension(binding): Extension<IngestionRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(path): Path<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(options) = QueryOptions::parse(raw_query.as_deref(), false) else {
        return audited_mutation_concealment(
            mutations,
            &binding.base,
            &QueryOptions::default(),
            &claims,
            None,
            &correlation,
            FailedCheck::Visibility,
        )
        .await;
    };
    let surface = match admit_ingestion(
        &service,
        mutations,
        &binding.base,
        &claims,
        &options,
        &headers,
        &correlation,
    )
    .await
    {
        Ok(surface) => surface,
        Err(response) => return response,
    };
    let Some(run_id) = path_run_id(&path) else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    let Some(chunk_index) = path_chunk_index(&path) else {
        return audited_mutation_refusal(
            mutations,
            &binding.base,
            &surface.context,
            None,
            concealed(FailedCheck::Visibility),
            &correlation,
        )
        .await;
    };
    match mutations
        .ingestion_chunk_receipt(
            &surface.context,
            &correlation,
            &binding.base.entity_id,
            run_id,
            chunk_index,
        )
        .await
    {
        Ok(receipt) => ingestion_response(StatusCode::OK, receipt),
        // A refusal after the ingestion request entry is already answered in
        // the ingestion schema; any other refusal owes the journal its
        // single refusal entry here, so an audit outage gates it.
        Err(refusal) if refusal.answered => ingestion_problem(refusal.error),
        Err(refusal) => {
            audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                ingestion_problem(refusal.error),
                &correlation,
            )
            .await
        }
    }
}

/// One no-store JSON answer. Run state is caller-bound and perishable, so
/// nothing about it may be stored.
fn ingestion_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
            (VARY, "authorization, accept"),
        ],
        Json(body),
    )
        .into_response()
}

/// Map the closed ingestion service vocabulary onto the registered problems.
/// Typed locations identify fixed members or fields admitted by the request grant.
fn ingestion_problem(error: IngestionServiceError) -> Response {
    match error {
        IngestionServiceError::RequestInvalid
        | IngestionServiceError::InvalidTimerWindow { .. } => invalid_request(),
        IngestionServiceError::RequestInvalidAt(location) => invalid_request_at(&location),
        // Only `ingestion_chunk_problem` knows the caller, so only it names Actions.
        IngestionServiceError::ProposalRequired { .. } => {
            crate::correlation::proposal_required_response(Vec::new())
        }
        IngestionServiceError::PreconditionFailed => precondition_failed(),
        IngestionServiceError::ActingForNotHeld => super::acting_for::acting_for_not_held(),
        IngestionServiceError::NotFound => concealed(FailedCheck::Visibility),
        IngestionServiceError::ProfileMismatch => refusal_problem(
            ProblemCode::IngestionProfileMismatch,
            FailedCheck::AccessProfile,
        ),
        IngestionServiceError::RunNotOpen => fixed_problem(ProblemCode::IngestionRunNotOpen),
        IngestionServiceError::RunBlocked => fixed_problem(ProblemCode::IngestionRunBlocked),
        IngestionServiceError::ChunkMismatch => fixed_problem(ProblemCode::IngestionChunkMismatch),
        IngestionServiceError::ReceiptErased => fixed_problem(ProblemCode::IngestionReceiptErased),
        IngestionServiceError::Unavailable => fixed_problem(ProblemCode::ServiceUnavailable),
    }
}

/// The answer to a refused chunk. Its items are direct Record writes, so
/// policy refuses them as it refuses the write routes.
fn ingestion_chunk_problem(
    error: IngestionServiceError,
    service: &HttpService,
    claims: &VerifiedRequestClaims,
    entity_id: &str,
    readable_fields: &BTreeSet<String>,
) -> Response {
    match error {
        IngestionServiceError::ProposalRequired { operation } => {
            crate::correlation::proposal_required_response(super::actions::startable_for(
                service, claims, entity_id, operation,
            ))
        }
        IngestionServiceError::InvalidTimerWindow {
            at_field,
            not_after_field,
        } if readable_fields.contains(&at_field) && readable_fields.contains(&not_after_field) => {
            crate::correlation::timer_window_response(at_field, not_after_field)
        }
        error => ingestion_problem(error),
    }
}

/// The problem one ingestion refusal inside the ordinary batch path answers
/// under. The codes, statuses, and sentences are the catalogue's own.
pub(super) fn batch_refusal_problem(refusal: crate::mutation::IngestionRefusal) -> Response {
    match refusal {
        crate::mutation::IngestionRefusal::RunNotOpen => {
            fixed_problem(ProblemCode::IngestionRunNotOpen)
        }
        crate::mutation::IngestionRefusal::ChunkMismatch => {
            fixed_problem(ProblemCode::IngestionChunkMismatch)
        }
        crate::mutation::IngestionRefusal::BindingChanged
        | crate::mutation::IngestionRefusal::AuthorityClosed => {
            fixed_problem(ProblemCode::IngestionRunBlocked)
        }
        crate::mutation::IngestionRefusal::ReceiptErased => {
            fixed_problem(ProblemCode::IngestionReceiptErased)
        }
    }
}

/// The exact create-run document: the operation, the selected profile, the
/// binding the run announces, and the derived input counts. Every member is
/// required and no other member is admitted.
fn parse_create_run_body(
    body: &[u8],
    entity_id: &str,
) -> Result<IngestionRunCreateInput, Option<RequestLocation>> {
    use IngestionMember as Member;
    let value = parse_json_strict(body).map_err(|_| None)?;
    let object = ingestion_request_object(&value, &Member::RUN)?;
    let text = |member: Member| {
        object
            .get(member.name())
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| Some(member.location()))
    };
    let operation = text(Member::Operation)?;
    if !matches!(operation.as_str(), "create" | "patch") {
        return Err(Some(Member::Operation.location()));
    }
    let input_digest = text(Member::InputDigest)?;
    if !valid_digest(&input_digest) {
        return Err(Some(Member::InputDigest.location()));
    }
    let chunk_algorithm_version = text(Member::ChunkAlgorithmVersion)?;
    if chunk_algorithm_version != crate::data::RUN_CHUNK_ALGORITHM_VERSION {
        return Err(Some(Member::ChunkAlgorithmVersion.location()));
    }
    let count = |member: Member, minimum: i64| {
        ingestion_integer(object, member)
            .ok()
            .filter(|value| (minimum..=MAXIMUM_JAVASCRIPT_SAFE_INTEGER).contains(value))
            .ok_or_else(|| Some(member.location()))
    };
    Ok(IngestionRunCreateInput {
        entity_id: entity_id.to_owned(),
        operation,
        profile_id: text(Member::ProfileId)?,
        package_revision: text(Member::PackageRevision)?,
        schema_fingerprint: text(Member::SchemaFingerprint)?,
        input_digest,
        input_length: count(Member::InputLength, 0)?,
        item_count: count(Member::ItemCount, 1)?,
        chunk_count: count(Member::ChunkCount, 1)?,
        chunk_algorithm_version,
    })
}

fn ingestion_request_object<'a>(
    value: &'a Value,
    members: &[IngestionMember],
) -> Result<&'a Map<String, Value>, Option<RequestLocation>> {
    let object = value.as_object().ok_or(None)?;
    if object
        .keys()
        .any(|key| !members.iter().any(|member| member.name() == key))
    {
        return Err(None);
    }
    for member in members {
        if !object.contains_key(member.name()) {
            return Err(Some(member.location()));
        }
    }
    Ok(object)
}

fn ingestion_integer(
    object: &Map<String, Value>,
    member: IngestionMember,
) -> Result<i64, Option<RequestLocation>> {
    object
        .get(member.name())
        .and_then(Value::as_u64)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or_else(|| Some(member.location()))
}

struct ParsedChunkBody {
    chunk_index: i64,
    items: Vec<Value>,
    digest: String,
    prefix_digest: String,
}

/// The exact chunk-submission document: the chunk index, the bounded batch
/// items the compiled batch operation accepts, and the two digests that bind
/// the canonical chunk and the committed input prefix. Every member is
/// required and no other member is admitted.
fn parse_chunk_body(
    body: &[u8],
    maximum_items: usize,
) -> Result<ParsedChunkBody, Option<RequestLocation>> {
    use IngestionMember as Member;
    let value = parse_json_strict(body).map_err(|_| None)?;
    let object = ingestion_request_object(&value, &Member::CHUNK)?;
    let chunk_index = ingestion_integer(object, Member::ChunkIndex)?;
    let digest = |member: Member| {
        object
            .get(member.name())
            .and_then(Value::as_str)
            .filter(|value| valid_digest(value))
            .map(str::to_owned)
            .ok_or_else(|| Some(member.location()))
    };
    let digest_value = digest(Member::Digest)?;
    let prefix_digest = digest(Member::PrefixDigest)?;
    let announced = object
        .get(Member::Items.name())
        .and_then(Value::as_array)
        .filter(|items| (1..=maximum_items).contains(&items.len()))
        .ok_or_else(|| Some(Member::Items.location()))?;
    let mut items = Vec::with_capacity(announced.len());
    for (index, item) in announced.iter().enumerate() {
        if !item.is_object() {
            return Err(Some(RequestLocation::batch_item(index, None)));
        }
        items.push(item.clone());
    }
    Ok(ParsedChunkBody {
        chunk_index,
        items,
        digest: digest_value,
        prefix_digest,
    })
}

/// One sha256 digest as exactly 64 lowercase hex characters.
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// One run id from a path segment in canonical lowercase UUID form, so a
/// malformed id is an unknown run and never a parse side channel.
fn path_run_id(path: &HashMap<String, String>) -> Option<Uuid> {
    let value = path.get("run_id")?.as_str();
    Uuid::parse_str(value)
        .ok()
        .filter(|identifier| identifier.to_string() == value)
}

/// One chunk index from a path segment in canonical nonnegative decimal form.
fn path_chunk_index(path: &HashMap<String, String>) -> Option<i64> {
    let value = path.get("chunk_index")?.as_str();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed = value.parse::<i64>().ok()?;
    (parsed >= 0 && parsed.to_string() == value).then_some(parsed)
}

struct IngestionListQuery {
    status: Option<String>,
    input_digest: Option<String>,
    after_run_id: Option<Uuid>,
    limit: i64,
}

fn ingestion_list_admission_options(raw: Option<&str>) -> Result<QueryOptions, ()> {
    let Some(raw) = raw else {
        return Ok(QueryOptions::default());
    };
    if raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(());
    }
    let mut access_profile = None;
    for pair in raw.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            if percent_decode(pair).ok().as_deref() == Some("accessProfile") {
                return Err(());
            }
            continue;
        };
        let Ok(name) = percent_decode(name) else {
            continue;
        };
        if name != "accessProfile" {
            continue;
        }
        let value = percent_decode(value).map_err(|_| ())?;
        if !strict_query::valid_config_identifier(&value) || access_profile.replace(value).is_some()
        {
            return Err(());
        }
    }
    Ok(QueryOptions {
        parsed: strict_query::ParsedReadQuery {
            access_profile,
            as_of: None,
            mode: strict_query::ParsedReadQueryMode::Query(
                strict_query::ReadQueryOptions::default(),
            ),
        },
        historical: None,
    })
}

fn ingestion_list_parameter(name: &str) -> Option<&'static str> {
    match name {
        "accessProfile" => Some("accessProfile"),
        "limit" => Some("limit"),
        "cursor" => Some("cursor"),
        "status" => Some("status"),
        "inputDigest" => Some("inputDigest"),
        _ => None,
    }
}

fn ingestion_list_error(name: &str) -> QueryParseError {
    ingestion_list_parameter(name).map_or(QueryParseError::Invalid, QueryParseError::InvalidAt)
}

/// The query an ingestion listing admits: the access profile every ingestion
/// operation re-authorizes under, the bounded page size, the keyset cursor,
/// and the status and input-digest filters. Any other member is invalid,
/// exactly like the strict read query.
fn parse_list_query(raw: Option<&str>) -> Result<IngestionListQuery, QueryParseError> {
    let mut access_profile_seen = false;
    let mut limit = crate::ingestion_store::DEFAULT_RUN_PAGE_SIZE;
    let mut limit_seen = false;
    let mut after_run_id = None;
    let mut status = None;
    let mut input_digest = None;
    if let Some(raw) = raw {
        if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
            return Err(QueryParseError::Invalid);
        }
        for pair in raw.split('&') {
            let (name, value) = pair.split_once('=').ok_or(QueryParseError::Invalid)?;
            let name = percent_decode(name).map_err(|_| QueryParseError::Invalid)?;
            if name == "after" {
                return Err(QueryParseError::InvalidAt("after"));
            }
            let value = percent_decode(value).map_err(|_| ingestion_list_error(&name))?;
            match name.as_str() {
                "accessProfile" => {
                    if !strict_query::valid_config_identifier(&value) || access_profile_seen {
                        return Err(QueryParseError::InvalidAt("accessProfile"));
                    }
                    access_profile_seen = true;
                }
                "limit" => {
                    let parsed = parse_page_limit(&value)
                        .map_err(|_| QueryParseError::InvalidAt("limit"))?;
                    if limit_seen {
                        return Err(QueryParseError::InvalidAt("limit"));
                    }
                    limit_seen = true;
                    limit = parsed;
                }
                "cursor" => {
                    let cursor = parse_run_cursor(&value)
                        .map_err(|_| QueryParseError::InvalidAt("cursor"))?;
                    if after_run_id.replace(cursor).is_some() {
                        return Err(QueryParseError::InvalidAt("cursor"));
                    }
                }
                "status" => {
                    if crate::ingestion_store::IngestionRunStatus::parse(&value).is_none()
                        || status.replace(value).is_some()
                    {
                        return Err(QueryParseError::InvalidAt("status"));
                    }
                }
                "inputDigest" => {
                    if !valid_digest(&value) || input_digest.replace(value).is_some() {
                        return Err(QueryParseError::InvalidAt("inputDigest"));
                    }
                }
                _ => return Err(QueryParseError::Invalid),
            }
        }
    }
    Ok(IngestionListQuery {
        status,
        input_digest,
        after_run_id,
        limit,
    })
}

/// One page size in canonical decimal form within the store's fixed bounds.
fn parse_page_limit(value: &str) -> Result<i64, QueryParseError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QueryParseError::Invalid);
    }
    let parsed = value
        .parse::<u64>()
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .ok_or(QueryParseError::Invalid)?;
    if parsed == 0 || parsed > crate::ingestion_store::MAX_RUN_PAGE_SIZE as u64 {
        return Err(QueryParseError::Invalid);
    }
    Ok(parsed as i64)
}

/// One keyset cursor in canonical lowercase UUID form, so a malformed cursor
/// is refused as input instead of silently matching nothing.
fn parse_run_cursor(value: &str) -> Result<Uuid, QueryParseError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|identifier| identifier.to_string() == value)
        .ok_or(QueryParseError::Invalid)
}

/// The authorized `import` surfaces of one caller. An `import` route is never
/// mounted as a route of its own, so it is absent from the visible surfaces;
/// the ingestion-run document is the only place it is advertised.
pub(super) fn import_surfaces<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> Vec<AuthorizedSurface<'a>> {
    if service.mutations.is_none() {
        return Vec::new();
    }
    service
        .registry
        .routes()
        .routes
        .iter()
        .filter(|route| route.operation == Operation::Import)
        .filter(|route| {
            service
                .registry
                .entities()
                .get(&route.entity_id)
                .is_some_and(|entity| entity.batch.is_some())
        })
        .filter_map(|route| authorize_route_for_discovery(service, route, claims, options))
        .collect()
}

/// Advertise the ingestion routes of one selected profile. Like the attachment
/// operations, they are appended to the compiled-route document only for a
/// caller that holds the batch or import operation under the selected profile
/// and answers with a principal, and they never appear in `/v1/registry`.
pub(super) fn append_openapi(
    surfaces: &[AuthorizedSurface<'_>],
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    let entries = surfaces.iter().filter_map(|surface| {
        (surface.read_path.is_none() && surface.context.principal().is_some()).then_some(
            crate::ingestion_artifacts::IngestionOpenApiEntry {
                entity: surface.entity,
                route: surface.route,
                access_profiles: crate::artifacts::OpenApiAccessProfiles::Selected(
                    surface.context.selected_profile(),
                ),
            },
        )
    });
    crate::ingestion_artifacts::append_openapi(entries, paths, schemas);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::IngestionApiOperation;
    use crate::ingestion_artifacts::{ingestion_chunk_receipt_schema, ingestion_responses};
    use crate::subject_access_log::ACCESS_REASON_HEADER;
    use context::AccessBindingRefusal;

    #[test]
    fn ingestion_receipt_batch_uses_the_nested_record_contract() {
        let receipt = ingestion_chunk_receipt_schema();
        let batch = &receipt["properties"]["batch"];
        assert_eq!(batch["required"], json!(["snapshot", "results"]));

        let results = &batch["properties"]["results"];
        assert_eq!(results["maxItems"], json!(crate::compiler::MAX_BATCH_ITEMS));
        let item = &results["items"];
        assert_eq!(item["required"], json!(["operation", "record", "etag"]));

        let record = &item["properties"]["record"];
        assert_eq!(
            record["required"],
            json!(["recordId", "revisionId", "domainData"])
        );
        assert_eq!(record["properties"]["recordId"]["format"], "uuid");
        assert_eq!(record["properties"]["revisionId"]["type"], "string");
        assert_eq!(record["properties"]["domainData"]["type"], "object");
    }

    fn operator_context(requires_reason: bool) -> AuthorizedRequestContext {
        AuthorizedRequestContext::new(
            Some("operator".to_owned()),
            None,
            "operator".to_owned(),
            vec![],
        )
        .with_access_reason_requirement(requires_reason)
    }

    #[test]
    fn batch_ingestion_requires_a_valid_reason_when_its_grant_does() {
        let mut batch = operator_context(true);
        let mut headers = HeaderMap::new();
        for value in [None, Some("!")] {
            if let Some(value) = value {
                headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static(value));
            }
            assert_eq!(
                validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers),
                Err(AccessBindingRefusal::ReasonRequired)
            );
        }

        let valid = HeaderValue::from_static("cmV2aWV3");
        headers.insert(ACCESS_REASON_HEADER, valid.clone());
        headers.append(ACCESS_REASON_HEADER, valid.clone());
        assert_eq!(
            validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers),
            Err(AccessBindingRefusal::ReasonRequired)
        );
        headers.insert(ACCESS_REASON_HEADER, valid);
        validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers).unwrap();
        assert_eq!(batch.access_reason(), None);
    }

    #[test]
    fn only_batch_ingestion_can_supply_a_targets_required_reason() {
        let ordinary = operator_context(false)
            .with_reference_context("open", operator_context(false))
            .with_reference_context("restricted", operator_context(true));
        let mut batch = ordinary.clone();
        let targets = |context: &AuthorizedRequestContext| {
            context
                .reference_contexts()
                .map(|(target, _)| target.clone())
                .collect::<Vec<_>>()
        };
        let mut headers = HeaderMap::new();
        validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers).unwrap();
        assert_eq!(targets(&batch), ["open"]);
        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("!"));
        validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers).unwrap();
        assert_eq!(targets(&batch), ["open"]);
        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("cmV2aWV3"));
        validate_ingestion_access_reason(Operation::Batch, &mut batch, &headers).unwrap();
        assert_eq!(targets(&batch), ["open", "restricted"]);
        assert_eq!(batch.access_reason(), None);

        let mut import = ordinary;
        validate_ingestion_access_reason(Operation::Import, &mut import, &headers).unwrap();
        assert_eq!(targets(&import), ["open"]);
        assert_eq!(import.access_reason(), None);
    }

    #[test]
    fn ingestion_openapi_publishes_the_selected_grants_reason_precondition() {
        for (bulk, operations, requires_reason) in [
            (Operation::Batch, json!(["create", "get", "batch"]), true),
            (Operation::Batch, json!(["create", "get", "batch"]), false),
            (Operation::Import, json!(["import"]), false),
        ] {
            let source = json!({
                "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                "kind":"BRegProject",
                "project":{"id":"ingestion-contract","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                "datasets":{"entries":{}},
                "recordTypes":{"entry":{
                    "primaryDataset":"entries","route":"entries","mutationMode":"mutable","classification":"internal",
                    "batch":{"maximumItems":3,"maximumBytes":4096},
                    "fields":[{"id":"label","type":"string","maximumLength":64,"classification":"internal"}]
                }},
                "accessProfiles":{"operator":{
                    "default":true,"principalClaim":"sub","requiredScopes":["records:write"],
                    "requireAccessReason":requires_reason,
                    "permissions":{"records":[{
                        "recordType":"entry","operations":operations,"writableFields":["label"],
                        "rowBoundaries":"unrestricted"
                    }]}
                }}
            });
            let project =
                crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
            let registry = crate::compiler::compile_project(
                &project,
                &[],
                crate::compiler::CompileProfile::Authoring,
            )
            .unwrap();
            let entity = &registry.entities()["entry"];
            let route = crate::data::ingestion_route(&registry, "entry", "operator").unwrap();
            assert_eq!(route.operation, bulk);
            let surface = AuthorizedSurface {
                route,
                entity,
                response_entity: entity,
                context: operator_context(requires_reason),
                readable_fields: BTreeSet::new(),
                read_path: None,
                admitted_profiles: vec!["operator".to_owned()],
            };
            let mut paths = Map::new();
            let mut schemas = Map::new();
            append_openapi(&[surface], &mut paths, &mut schemas);
            let root = "/v1/records/entries/ingestion-runs/{run_id}/chunks";
            let submit =
                &paths[root]["post"]["responses"]["200"]["content"]["application/json"]["schema"];
            let get = &paths[&format!("{root}/{{chunk_index}}/receipt")]["get"]["responses"]["200"]
                ["content"]["application/json"]["schema"];
            assert_eq!(submit["required"], json!(["run", "receipt"]));
            assert_eq!(&submit["properties"]["receipt"], get);
            let receipt = &schemas["IngestionChunkReceipt"];
            assert_eq!(
                receipt["required"],
                json!(["chunkIndex", "digest", "replayed", "erased", "batch"])
            );
            let results = &receipt["properties"]["batch"]["properties"]["results"];
            assert_eq!(results["maxItems"], crate::compiler::MAX_BATCH_ITEMS);
            assert_eq!(
                results["items"]["required"],
                json!(["operation", "record", "etag"])
            );
            let entries: Vec<_> = paths
                .values()
                .flat_map(|methods| methods.as_object().unwrap().values())
                .collect();
            assert_eq!(entries.len(), IngestionApiOperation::ALL.len());
            for entry in entries {
                assert_eq!(entry["x-registry-record-type"], "entry");
                assert!(entry.get("x-registry-entity").is_none());
                let is_chunk = entry["x-registry-operation"] == "ingestionSubmitChunk";
                let header = entry["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|parameter| parameter["name"] == "Registry-Access-Reason");
                assert_eq!(
                    header.map(|header| (
                        header["in"].as_str().unwrap(),
                        header["required"].as_bool().unwrap()
                    )),
                    (bulk == Operation::Batch && (requires_reason || is_chunk))
                        .then_some(("header", requires_reason))
                );
                let problem = &entry["responses"]["400"]["content"]["application/problem+json"]
                    ["examples"]["request.access-reason-required"]["value"];
                assert_eq!(
                    problem["code"].as_str(),
                    requires_reason.then_some("request.access-reason-required")
                );
                if requires_reason {
                    assert_eq!(problem["status"], 400);
                    assert!(problem.get("fieldPath").is_none());
                }
            }
        }
    }

    #[tokio::test]
    async fn an_ingestion_reference_precondition_keeps_its_opaque_problem() {
        let response = ingestion_problem(IngestionServiceError::PreconditionFailed);
        assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let problem: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["code"], "precondition.failed");
        assert!(problem.get("fieldPath").is_none());
    }

    #[test]
    fn ingestion_openapi_401_declares_www_authenticate_bearer() {
        let responses = ingestion_responses(
            "201",
            json!({"description": "Created"}),
            &[ProblemCode::AuthenticationRefused],
            false,
            false,
        );
        let header = &responses["401"]["headers"]["WWW-Authenticate"];
        assert_eq!(header, &crate::artifacts::bearer_challenge_header());
    }

    fn synthetic_surface<'a>(
        route: &'a CompiledRoute,
        entity: &'a CompiledEntity,
        context: AuthorizedRequestContext,
        read_path: Option<&'a crate::model::CompiledReadPath>,
    ) -> AuthorizedSurface<'a> {
        let profile = context.selected_profile().to_owned();
        AuthorizedSurface {
            route,
            entity,
            response_entity: entity,
            context,
            readable_fields: BTreeSet::new(),
            read_path,
            admitted_profiles: vec![profile],
        }
    }

    #[test]
    fn runtime_and_static_emitters_match_on_single_profile_and_narrow_on_multi_profile() {
        use crate::ingestion_artifacts::test_support::{
            assert_schemas_present_and_equal, chunk_item_one_of, compile_entry_project,
            has_reason_problem, ingestion_paths, normalize_runtime_access_profile, profile_spec,
            static_openapi,
        };

        for (operations, requires_reason, runtime_schema_ids, static_input_schema) in [
            (
                &["create", "get", "batch"][..],
                false,
                &["IngestionRun", "IngestionChunkReceipt"][..],
                "entry-batch-input",
            ),
            (
                &["create", "get", "batch"][..],
                true,
                &["IngestionRun", "IngestionChunkReceipt"][..],
                "entry-batch-input",
            ),
            (
                &["create", "patch", "get", "batch"][..],
                false,
                &["IngestionRun", "IngestionChunkReceipt"][..],
                "entry-batch-input",
            ),
            (
                &["import"][..],
                false,
                &[
                    "IngestionRun",
                    "IngestionChunkReceipt",
                    "entry-import-input",
                ][..],
                "entry-import-input",
            ),
        ] {
            let readable: &[&str] = if operations == ["import"] {
                &[]
            } else {
                &["label", "note"]
            };
            let registry = compile_entry_project(
                Some((3, 4096)),
                &[("label", true), ("note", false)],
                [(
                    "operator",
                    profile_spec(
                        true,
                        operations,
                        readable,
                        &["label", "note"],
                        requires_reason,
                    ),
                )],
            );
            let static_doc = static_openapi(&registry);
            let entity = &registry.entities()["entry"];
            let route = crate::data::ingestion_route(&registry, "entry", "operator").unwrap();
            let surface = synthetic_surface(route, entity, operator_context(requires_reason), None);
            let (mut runtime_paths, mut runtime_schemas) = (Map::new(), Map::new());
            append_openapi(&[surface], &mut runtime_paths, &mut runtime_schemas);

            assert_eq!(
                normalize_runtime_access_profile(&runtime_paths),
                ingestion_paths(&static_doc)
            );
            let static_schemas = static_doc["components"]["schemas"].as_object().unwrap();
            assert_schemas_present_and_equal(static_schemas, &runtime_schemas, runtime_schema_ids);
            assert!(
                static_schemas.contains_key(static_input_schema),
                "static OpenAPI missing {static_input_schema}"
            );
        }

        // Multi-profile batch: runtime narrows to the selected profile while static unions both.
        let registry = compile_entry_project(
            Some((3, 4096)),
            &[("label", true), ("note", false)],
            [
                (
                    "creator",
                    profile_spec(true, &["create", "batch"], &[], &["label"], false),
                ),
                (
                    "patcher",
                    profile_spec(
                        false,
                        &["patch", "get", "batch"],
                        &["label", "note"],
                        &["note"],
                        true,
                    ),
                ),
            ],
        );
        let entity = &registry.entities()["entry"];
        let route = crate::data::ingestion_route(&registry, "entry", "creator").unwrap();
        let creator_surface = synthetic_surface(
            route,
            entity,
            AuthorizedRequestContext::new(
                Some("creator-user".to_owned()),
                None,
                "creator".to_owned(),
                vec![],
            ),
            None,
        );
        let (mut runtime_paths, mut runtime_schemas) = (Map::new(), Map::new());
        append_openapi(&[creator_surface], &mut runtime_paths, &mut runtime_schemas);
        let runtime_chunk =
            &runtime_paths["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        assert_eq!(runtime_chunk["x-registry-accessProfile"], "creator");
        assert!(runtime_chunk.get("x-registry-accessProfiles").is_none());
        let runtime_items = chunk_item_one_of(runtime_chunk);
        assert_eq!(runtime_items.len(), 1);
        assert_eq!(
            runtime_items[0]["properties"]["operation"]["const"],
            "create"
        );
        assert!(!has_reason_problem(runtime_chunk));

        let static_doc = static_openapi(&registry);
        let static_chunk =
            &static_doc["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        assert_eq!(
            static_chunk["x-registry-accessProfiles"],
            json!(["creator", "patcher"])
        );
        assert_eq!(chunk_item_one_of(static_chunk).len(), 2);
        assert!(has_reason_problem(static_chunk));
    }

    #[test]
    fn runtime_ingestion_openapi_preserves_negative_filter_coverage() {
        use crate::ingestion_artifacts::test_support::{compile_entry_project, profile_spec};

        let registry = compile_entry_project(
            Some((3, 4096)),
            &[("label", false)],
            [(
                "operator",
                profile_spec(
                    true,
                    &["create", "get", "patch", "batch"],
                    &["label"],
                    &["label"],
                    false,
                ),
            )],
        );
        let plain_registry = compile_entry_project(
            None,
            &[("label", false)],
            [(
                "operator",
                profile_spec(true, &["create", "get"], &["label"], &["label"], false),
            )],
        );
        let entity = &registry.entities()["entry"];
        let plain_entity = &plain_registry.entities()["entry"];
        let batch_route = crate::data::ingestion_route(&registry, "entry", "operator").unwrap();
        let synthetic_read_path = crate::model::CompiledReadPath {
            id: "related".to_owned(),
            through: "entry".to_owned(),
            to: "plain".to_owned(),
            route: "related".to_owned(),
            source_ref: "entry".to_owned(),
            target_ref: "plain".to_owned(),
        };

        let mut surfaces = vec![
            // 1. Missing principal must never advertise ingestion routes or schemas.
            synthetic_surface(
                batch_route,
                entity,
                AuthorizedRequestContext::new(None, None, "operator".to_owned(), vec![]),
                None,
            ),
            // 2. A read_path surface must never advertise ingestion routes.
            synthetic_surface(
                batch_route,
                entity,
                operator_context(false),
                Some(&synthetic_read_path),
            ),
            // 3. An entity without batch bounds must never advertise ingestion routes.
            synthetic_surface(batch_route, plain_entity, operator_context(false), None),
        ];
        // 4. Non-batch/non-import operations must never advertise ingestion routes.
        surfaces.extend(
            registry
                .routes()
                .routes
                .iter()
                .filter(|route| !matches!(route.operation, Operation::Batch | Operation::Import))
                .map(|route| synthetic_surface(route, entity, operator_context(false), None)),
        );

        let mut paths = Map::new();
        let mut schemas = Map::new();
        append_openapi(&surfaces, &mut paths, &mut schemas);
        assert!(paths.is_empty());
        assert!(schemas.is_empty());
    }
}
