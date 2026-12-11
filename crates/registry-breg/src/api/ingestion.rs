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
use crate::compiler::IngestionApiOperation;
use crate::postgres::{
    IngestionChunkSubmitInput, IngestionRunCreateInput, IngestionRunListQuery,
    IngestionServiceError,
};
use crate::problem_location::IngestionMember;

/// The create-run document is a small fixed-shape binding, not a bulk input:
/// the source bytes stay with the caller and only digests travel.
const MAX_RUN_DOCUMENT_BYTES: usize = 4 * 1024;

/// The largest integer every JSON-number consumer decodes exactly (2^53 - 1,
/// the JavaScript safe-integer bound). The announced run counts travel as
/// JSON numbers, so a count above it would round silently in a downstream
/// client and misreport the run's own checkpoint metadata.
const MAXIMUM_JAVASCRIPT_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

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
            invalid_request(),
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
            invalid_request(),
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
            invalid_request(),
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
        Err(refusal) if refusal.answered => {
            ingestion_problem_for_fields(refusal.error, &surface.readable_fields)
        }
        Err(refusal) => {
            audited_mutation_refusal(
                mutations,
                &binding.base,
                &surface.context,
                None,
                ingestion_problem_for_fields(refusal.error, &surface.readable_fields),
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

fn ingestion_problem_for_fields(
    error: IngestionServiceError,
    readable_fields: &BTreeSet<String>,
) -> Response {
    match error {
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
    let mut advertised = false;
    for surface in surfaces.iter().filter(|surface| {
        matches!(
            surface.route.operation,
            Operation::Batch | Operation::Import
        ) && surface.read_path.is_none()
            && surface.context.principal().is_some()
    }) {
        let Some(batch) = surface.entity.batch.as_ref() else {
            continue;
        };
        let profile = &surface.entity.access_profiles[surface.context.selected_profile()];
        let through_batch = surface.route.operation == Operation::Batch;
        let requires_reason = through_batch && profile.require_access_reason;
        let parameters = |mut parameters: Vec<Value>, supplies_target_reason| {
            if through_batch && (requires_reason || supplies_target_reason) {
                parameters.push(access_reason_parameter(requires_reason));
            }
            parameters
        };
        let responses = |status, schema, operation: IngestionApiOperation| {
            ingestion_responses(status, schema, operation.problem_codes(), requires_reason)
        };
        let input_schema_id =
            crate::artifacts::openapi_input_schema_id(&surface.entity.id, surface.route.operation);
        // The batch input schema is collected from the visible routes; an
        // import route is not one of them, so its input schema is added here.
        if surface.route.operation == Operation::Import {
            schemas.entry(input_schema_id.clone()).or_insert_with(|| {
                crate::artifacts::openapi_entity_input_schema(
                    surface.entity,
                    Some(&profile.writable_fields),
                )
            });
        }
        let (allow_create, allow_patch) = match surface.route.operation {
            Operation::Import => (true, false),
            _ => (
                profile.operations.contains(&Operation::Create),
                profile.operations.contains(&Operation::Patch),
            ),
        };
        let root = format!("/v1/records/{}/ingestion-runs", surface.entity.route);
        let operation_id = |name: &str| format!("{}.ingestion.{name}", surface.entity.id);
        let methods = paths
            .entry(root.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        methods.insert(
            "post".to_owned(),
            json!({
                "operationId": operation_id("createRun"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionCreateRun",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "parameters": parameters(vec![access_profile_parameter()], false),
                "requestBody": {
                    "required": true,
                    "content": {"application/json": {"schema": create_run_schema()}}
                },
                "responses": responses(
                    "201",
                    create_run_answer(),
                    IngestionApiOperation::CreateRun,
                ),
            }),
        );
        methods.insert(
            "get".to_owned(),
            json!({
                "operationId": operation_id("listRuns"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionListRuns",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "parameters": parameters(vec![
                    access_profile_parameter(),
                    json!({
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "description": "The bounded page size. The default and maximum are the run store's own.",
                        "schema": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": crate::ingestion_store::MAX_RUN_PAGE_SIZE,
                            "default": crate::ingestion_store::DEFAULT_RUN_PAGE_SIZE
                        }
                    }),
                    json!({
                        "name": "cursor",
                        "in": "query",
                        "required": false,
                        "description": "The keyset cursor: only runs ordered before this run id.",
                        "schema": {"type": "string", "format": "uuid"}
                    }),
                    json!({
                        "name": "status",
                        "in": "query",
                        "required": false,
                        "description": "Only runs in one status.",
                        "schema": {
                            "type": "string",
                            "enum": ["open", "complete", "cancelled", "blocked"]
                        }
                    }),
                    json!({
                        "name": "inputDigest",
                        "in": "query",
                        "required": false,
                        "description": "Only runs announced with this input digest.",
                        "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                    })
                ], false),
                "responses": responses(
                    "200",
                    list_runs_answer(),
                    IngestionApiOperation::ListRuns,
                ),
            }),
        );
        let run_path = paths
            .entry(format!("{root}/{{run_id}}"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        run_path.insert(
            "get".to_owned(),
            json!({
                "operationId": operation_id("readRun"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionReadRun",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], false),
                "responses": responses(
                    "200",
                    run_answer(),
                    IngestionApiOperation::ReadRun,
                ),
            }),
        );
        let chunks_path = paths
            .entry(format!("{root}/{{run_id}}/chunks"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        chunks_path.insert(
            "post".to_owned(),
            json!({
                "operationId": operation_id("submitChunk"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionSubmitChunk",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "x-registry-maximumItems": batch.maximum_items,
                "x-registry-maximumBytes": batch.maximum_bytes,
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], true),
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": submit_chunk_schema(
                                &input_schema_id,
                                batch,
                                allow_create,
                                allow_patch.then(|| {
                                    crate::artifacts::json_patch_array_schema(
                                        surface.entity,
                                        [surface.context.selected_profile()],
                                    )
                                    .0
                                }),
                            )
                        }
                    }
                },
                "responses": responses(
                    "200",
                    json!({
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["run", "receipt"],
                        "properties": {
                            "run": {"$ref": "#/components/schemas/IngestionRun"},
                            "receipt": {
                                "$ref": "#/components/schemas/IngestionChunkReceipt"
                            }
                        }
                    }),
                    IngestionApiOperation::SubmitChunk,
                ),
            }),
        );
        let cancel_path = paths
            .entry(format!("{root}/{{run_id}}/cancel"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        cancel_path.insert(
            "post".to_owned(),
            json!({
                "operationId": operation_id("cancelRun"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionCancelRun",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], false),
                "responses": responses(
                    "200",
                    run_answer(),
                    IngestionApiOperation::CancelRun,
                ),
            }),
        );
        let receipt_path = paths
            .entry(format!("{root}/{{run_id}}/chunks/{{chunk_index}}/receipt"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        receipt_path.insert(
            "get".to_owned(),
            json!({
                "operationId": operation_id("chunkReceipt"),
                "x-registry-record-type": surface.entity.id,
                "x-registry-operation": "ingestionChunkReceipt",
                "security": [{"bearerAuth": []}],
                "x-registry-accessProfile": surface.context.selected_profile(),
                "parameters": parameters(vec![
                    access_profile_parameter(),
                    run_id_parameter(),
                    json!({
                        "name": "chunk_index",
                        "in": "path",
                        "required": true,
                        "schema": {"type": "integer", "minimum": 0}
                    })
                ], false),
                "responses": responses(
                    "200",
                    json!({"$ref": "#/components/schemas/IngestionChunkReceipt"}),
                    IngestionApiOperation::ChunkReceipt,
                ),
            }),
        );
        advertised = true;
    }
    if advertised {
        schemas.insert("IngestionRun".to_owned(), ingestion_run_schema());
        schemas.insert(
            "IngestionChunkReceipt".to_owned(),
            ingestion_chunk_receipt_schema(),
        );
    }
}

fn access_reason_parameter(required: bool) -> Value {
    json!({
        "name": "Registry-Access-Reason",
        "in": "header",
        "required": required,
        "description": "The access reason as unpadded base64url UTF-8. A Batch chunk also needs it to name a reference whose target grant requires a reason.",
        "schema": {"type": "string", "minLength": 1, "maxLength": 684, "pattern": "^[A-Za-z0-9_-]+$"}
    })
}

fn access_profile_parameter() -> Value {
    json!({
        "name": "accessProfile",
        "in": "query",
        "required": false,
        "description": "The access profile every ingestion operation re-authorizes under.",
        "schema": {"type": "string"}
    })
}

fn run_id_parameter() -> Value {
    json!({
        "name": "run_id",
        "in": "path",
        "required": true,
        "description": "The ingestion run the operation drives.",
        "schema": {"type": "string", "format": "uuid"}
    })
}

/// The create-run answer: the stored run under its id.
fn create_run_answer() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["run"],
        "properties": {"run": {"$ref": "#/components/schemas/IngestionRun"}}
    })
}

/// The read-run answer: the stored run under its id.
fn run_answer() -> Value {
    create_run_answer()
}

/// The list answer: one bounded, creator-scoped page with the keyset cursor.
fn list_runs_answer() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["runs", "hasMore", "nextCursor"],
        "properties": {
            "runs": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/IngestionRun"}
            },
            "hasMore": {"type": "boolean"},
            "nextCursor": {"type": ["string", "null"], "format": "uuid"}
        }
    })
}

/// The success and problem responses of one ingestion operation. Only the
/// statuses the operation's closed vocabulary names are documented, and every
/// answer is caller-bound, so no response may be stored.
fn ingestion_responses(
    success_status: &str,
    success_schema: Value,
    problems: &[ProblemCode],
    requires_reason: bool,
) -> Value {
    let mut responses = Map::from_iter([(
        success_status.to_owned(),
        json!({
            "description": "The ingestion answer.",
            "headers": {
                "Cache-Control": {
                    "description": "Caller-dependent responses must not be stored.",
                    "schema": {"const": "no-store"}
                },
                "Vary": {
                    "description": "Responses vary by authorization and negotiated representation.",
                    "schema": {"type": "string"}
                }
            },
            "content": {"application/json": {"schema": success_schema}}
        }),
    )]);
    for status in [400u16, 401, 403, 404, 409, 410, 412, 415, 503] {
        let codes = problems
            .iter()
            .copied()
            .chain(requires_reason.then_some(ProblemCode::RequestAccessReasonRequired))
            .filter(|code| code.status() == status)
            .collect::<Vec<_>>();
        if codes.is_empty() {
            continue;
        }
        let examples = codes
            .iter()
            .map(|code| {
                (
                    code.code().to_owned(),
                    json!({"value": {
                        "type": crate::problem::type_uri(code.code()),
                        "title": code.title(),
                        "status": code.status(),
                        "detail": code.description(),
                        "code": code.code(),
                        "traceId": "11111111111111111111111111111111"
                    }}),
                )
            })
            .collect::<Map<_, _>>();
        let mut headers = json!({
            "traceparent": {
                "description": "Trace context for this problem response.",
                "schema": {"type": "string", "minLength": 55, "maxLength": 55}
            },
            "Cache-Control": {
                "description": "Caller-dependent responses must not be stored.",
                "schema": {"const": "no-store"}
            }
        });
        if status == 401 {
            headers["WWW-Authenticate"] = crate::artifacts::bearer_challenge_header();
        }
        responses.insert(
            status.to_string(),
            json!({
                "description": "Problem response",
                "headers": headers,
                "content": {
                    "application/problem+json": {
                        "schema": {"$ref": "#/components/schemas/Problem"},
                        "examples": examples
                    }
                }
            }),
        );
    }
    Value::Object(responses)
}

/// The create-run document the run is announced with.
fn create_run_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "operation", "profileId", "packageRevision", "schemaFingerprint", "inputDigest",
            "inputLength", "itemCount", "chunkCount", "chunkAlgorithmVersion"
        ],
        "properties": {
            "operation": {"type": "string", "enum": ["create", "patch"]},
            "profileId": {"type": "string", "minLength": 1},
            "packageRevision": {"type": "string", "minLength": 1},
            "schemaFingerprint": {"type": "string", "minLength": 1},
            "inputDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "inputLength": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "itemCount": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "chunkCount": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "chunkAlgorithmVersion": {"const": crate::data::RUN_CHUNK_ALGORITHM_VERSION}
        }
    })
}

/// The chunk-submission document: the items of the compiled batch operation
/// and the digests that bind the chunk to the announced input. The item
/// count bound is the compiled batch maximum, the same ceiling the ordinary
/// batch route enforces.
/// The chunk body: the batch item shapes the selected grant admits, each
/// create item's data drawn from the grant's input schema.
fn submit_chunk_schema(
    input_schema_id: &str,
    batch: &crate::contract::BatchSource,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    let items = crate::artifacts::openapi_batch_items_schema(
        json!({"$ref": format!("#/components/schemas/{input_schema_id}")}),
        batch.maximum_items,
        allow_create,
        patch_schema,
    );
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["chunkIndex", "items", "digest", "prefixDigest"],
        "properties": {
            "chunkIndex": {"type": "integer", "minimum": 0},
            "items": items,
            "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "prefixDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
        }
    })
}

/// The operational, value-free view of one ingestion run.
fn ingestion_run_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "runId", "status", "blockedReason", "recordType", "operation", "profileId",
            "packageRevision", "schemaFingerprint", "inputDigest", "inputLength", "itemCount",
            "chunkCount", "chunkAlgorithmVersion", "maximumItems", "maximumBytes",
            "nextChunkIndex", "committedItems", "committedPrefixDigest", "lastAttempt",
            "createdAt", "updatedAt", "complete"
        ],
        "properties": {
            "runId": {"type": "string", "format": "uuid"},
            "status": {"type": "string", "enum": ["open", "complete", "cancelled", "blocked"]},
            "blockedReason": {
                "oneOf": [
                    {"type": "null"},
                    {"type": "string", "enum": ["activePackageChanged", "importAuthorityClosed"]}
                ]
            },
            "recordType": {"type": "string"},
            "operation": {"type": "string", "enum": ["create", "patch"]},
            "profileId": {"type": "string"},
            "packageRevision": {"type": "string"},
            "schemaFingerprint": {"type": "string"},
            "inputDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "inputLength": {"type": "integer", "minimum": 1},
            "itemCount": {"type": "integer", "minimum": 1},
            "chunkCount": {"type": "integer", "minimum": 1},
            "chunkAlgorithmVersion": {"const": crate::data::RUN_CHUNK_ALGORITHM_VERSION},
            "maximumItems": {"type": "integer", "minimum": 1},
            "maximumBytes": {"type": "integer", "minimum": 1},
            "nextChunkIndex": {"type": "integer", "minimum": 0},
            "committedItems": {"type": "integer", "minimum": 0},
            "committedPrefixDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "lastAttempt": {
                "oneOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["outcome", "chunkIndex"],
                        "properties": {
                            "outcome": {
                                "type": "string",
                                "enum": [
                                    "committed", "replayed", "invalidItem", "refused",
                                    "bindingChanged", "importAuthorityClosed",
                                    "chunkMismatch", "runNotOpen", "unavailable"
                                ]
                            },
                            "chunkIndex": {"type": ["integer", "null"], "minimum": 0}
                        }
                    }
                ]
            },
            "createdAt": {"type": "string", "format": "date-time"},
            "updatedAt": {"type": "string", "format": "date-time"},
            "complete": {"type": "boolean"}
        }
    })
}

/// The stored answer of one committed chunk, held until the record history it
/// describes is erased.
fn ingestion_chunk_receipt_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["chunkIndex", "digest", "replayed", "erased", "batch"],
        "properties": {
            "chunkIndex": {"type": "integer", "minimum": 0},
            "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "replayed": {"type": "boolean"},
            "erased": {"const": false},
            "batch": crate::artifacts::batch_response_schema(
                json!({"type": "object"}),
                crate::compiler::MAX_BATCH_ITEMS,
                true,
                true,
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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
        );
        let header = &responses["401"]["headers"]["WWW-Authenticate"];
        assert_eq!(header, &crate::artifacts::bearer_challenge_header());
    }
}
