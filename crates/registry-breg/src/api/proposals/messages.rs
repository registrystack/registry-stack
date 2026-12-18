// SPDX-License-Identifier: Apache-2.0
//! The Proposal message thread: write, page and mark read. A write takes the
//! same admission, ETag and receipt boundary as every Proposal command; the
//! side it is written from follows the admitting entry, never the caller.
use super::*;

/// Admit the caller to the thread of Proposal `id`, and confirm the
/// Proposal is visible to them before any part of the request is read.
#[allow(clippy::too_many_arguments)]
async fn admit(
    service: &HttpService,
    id: &str,
    claims: &VerifiedRequestClaims,
    selected: Result<Option<String>, ()>,
    headers: &HeaderMap,
    method: HttpMethod,
    correlation: &RequestCorrelation,
) -> Result<(Uuid, CompiledAction, ProposalAuthority), Response> {
    let Some(mutations) = &service.mutations else {
        return Err(concealed(FailedCheck::Visibility));
    };
    let id = match Uuid::parse_str(id) {
        Ok(id) if !id.is_nil() => id,
        _ => return Err(concealed(FailedCheck::Visibility)),
    };
    let selected = selected.map_err(|_| concealed(FailedCheck::Visibility))?;
    let (action, authority) = authorize_target(
        service,
        mutations,
        id,
        claims,
        selected.as_deref(),
        headers,
        ProposalOperation::Message,
        method,
        correlation,
    )
    .await?;
    // A caller the Proposal's row boundaries or memberships hide learns
    // nothing from how the request is shaped: visibility comes first.
    if let Err(error) = mutations.proposal_visible(id, &authority).await {
        return Err(
            answers::visibility_refusal(mutations, &authority, method, correlation, error).await,
        );
    }
    Ok((id, action.clone(), authority))
}

/// The answer to a thread command: the caller's Proposal document when their
/// profile holds `get`, otherwise the review context with the thread when it
/// holds `get-review-context`.
async fn caller_view(
    service: Arc<HttpService>,
    action: &CompiledAction,
    id: Uuid,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    authority: &ProposalAuthority,
    correlation: &RequestCorrelation,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let profile = authority.common.access_profile().to_owned();
    let holds = |operation| {
        authorize(
            &service.registry,
            action,
            claims,
            Some(&profile),
            ProposalAuthorityOperation::Lifecycle(operation),
            Some(id),
            PartySelection::Exact(authority.party),
        )
    };
    if let Some(mut get) = holds(ProposalOperation::Get) {
        get.common = get.common.with_acting_for(authority.common.acting_for());
        return match mutations
            .proposal_document(id, &get, claims, correlation)
            .await
        {
            Ok((value, etag)) => json_response(value, Some(&etag)),
            Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
            Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
            Err(error) => proposal_target_problem(error),
        };
    }
    if holds(ProposalOperation::GetReviewContext).is_some() {
        return review_read(
            service.clone(),
            id.to_string(),
            claims.clone(),
            Some(format!("accessProfile={profile}&include=messages")),
            headers.clone(),
            ProposalOperation::GetReviewContext,
            ReviewAnswers::Omitted,
            ReviewMessages::OnRequest,
            correlation.clone(),
        )
        .await;
    }
    StatusCode::NO_CONTENT.into_response()
}

pub(in crate::api) async fn write(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (id, action, authority) = match admit(
        &service,
        &id,
        &claims,
        selected_profile(raw_query.as_deref()),
        &headers,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let refusal = async {
        if !single_content_type(&headers, "application/json") {
            return Err(unsupported_media_type());
        }
        let key = single_header(&headers, "idempotency-key")
            .filter(|key| valid_idempotency_key(key))
            .ok_or_else(missing_idempotency_key)?;
        let etag = single_header(&headers, "if-match")
            .filter(|etag| valid_if_match(etag))
            .ok_or_else(precondition_required)?;
        let bytes = bounded_body_to(body, 16_384)
            .await
            .map_err(|_| invalid_request())?;
        let value = parse_json_strict(&bytes).map_err(|_| invalid_request())?;
        let text = match value.as_object() {
            Some(object) if object.len() <= 1 => object.get("text"),
            _ => return Err(invalid_request()),
        };
        let text = text
            .and_then(Value::as_str)
            .filter(|text| crate::proposal_messages::valid_text(text))
            .ok_or_else(|| {
                invalid_request_at(
                    &crate::problem_location::RequestLocation::proposal_message_text(),
                )
            })?;
        Ok((key, etag, text.to_owned()))
    }
    .await;
    let (key, etag, text) = match refusal {
        Ok(values) => values,
        Err(response) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                response,
            )
            .await
        }
    };
    let outcome = mutations
        .proposal_mutation(ProposalMutationInput {
            action_id: &action.id,
            proposal_id: Some(id),
            operation: ProposalAuthorityOperation::Lifecycle(ProposalOperation::Message),
            authority: &authority,
            idempotency_key: key,
            expected_etag: Some(etag),
            input: None,
            submission_version: None,
            effect_digest: None,
            reason: None,
            executor_lease: None,
            rebase_start_authority: None,
            attachment: None,
            form: None,
            answer: None,
            message: Some(text),
            correlation: &correlation,
            human_identity: claims.human_identity(),
            claims: Some(&claims),
            access_headers: Some(&headers),
        })
        .await;
    match outcome {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            None,
            "",
            service.field_encryption.as_deref(),
        ),
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(error) => proposal_target_problem(error),
    }
}

pub(in crate::api) async fn list(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (id, _, authority) = match admit(
        &service,
        &id,
        &claims,
        proposal_admission_profile(raw_query.as_deref()),
        &headers,
        HttpMethod::Get,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let (before, limit) = match page_inputs(raw_query.as_deref()) {
        Ok(page) => page,
        Err(error) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Get,
                &correlation,
                error.problem(),
            )
            .await
        }
    };
    match mutations
        .proposal_messages_page(id, &authority, before, limit, &correlation)
        .await
    {
        Ok(value) => json_response(value, None),
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
        Err(error) => proposal_target_problem(error),
    }
}

/// Parse the page inputs only after the bounded profile selection and visibility check.
fn page_inputs(raw: Option<&str>) -> Result<(Option<i64>, i64), PageError> {
    let mut cursor = None;
    let mut limit = None;
    for pair in raw.into_iter().flat_map(|query| query.split('&')) {
        let (name, value) = pair.split_once('=').ok_or(PageError::InvalidQuery)?;
        let name = percent_decode(name).map_err(|_| PageError::InvalidQuery)?;
        let (slot, parameter) = match name.as_str() {
            "accessProfile" => continue,
            "cursor" => (&mut cursor, "cursor"),
            "limit" => (&mut limit, "limit"),
            "after" => return Err(PageError::RetiredAfter),
            _ => return Err(PageError::InvalidQuery),
        };
        if slot.replace(value).is_some() {
            return Err(PageError::Parameter(ProblemCode::RequestInvalid, parameter));
        }
    }
    let position = |value| {
        percent_decode(value)
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
    };
    let before = cursor
        .map(|value| {
            percent_decode(value)
                .ok()
                .filter(|value| matches!(value.as_bytes().first(), Some(b'1'..=b'9')))
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or(PageError::Parameter(
                    ProblemCode::QueryCursorInvalid,
                    "cursor",
                ))
        })
        .transpose()?;
    let limit = limit
        .map(|value| {
            position(value)
                .filter(|limit| (1..=crate::proposal_messages::MAX_PAGE_ITEMS).contains(limit))
                .ok_or(PageError::Parameter(ProblemCode::RequestInvalid, "limit"))
        })
        .transpose()?
        .unwrap_or(crate::proposal_messages::DOCUMENT_ITEMS);
    Ok((before, limit))
}

enum PageError {
    InvalidQuery,
    RetiredAfter,
    Parameter(ProblemCode, &'static str),
}

impl PageError {
    fn problem(self) -> Response {
        match self {
            Self::InvalidQuery => invalid_query_at("query"),
            Self::RetiredAfter => invalid_query_at_with_detail(
                "query",
                "The Proposal thread takes `cursor` for its page position; `after` is not accepted.",
            ),
            Self::Parameter(code, parameter) => crate::correlation::problem_response_with_field_path(
                StatusCode::BAD_REQUEST,
                code.title(),
                code.description(),
                code.code(),
                parameter,
            ),
        }
    }
}

pub(in crate::api) async fn mark_read(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (id, action, authority) = match admit(
        &service,
        &id,
        &claims,
        selected_profile(raw_query.as_deref()),
        &headers,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let through = async {
        if !single_content_type(&headers, "application/json") {
            return Err(unsupported_media_type());
        }
        let bytes = bounded_body_to(body, 1024)
            .await
            .map_err(|_| invalid_request())?;
        let value = parse_json_strict(&bytes).map_err(|_| invalid_request())?;
        match value.as_object() {
            Some(object) if object.len() <= 1 => object
                .get("through")
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or_else(|| {
                    invalid_request_at(
                        &crate::problem_location::RequestLocation::proposal_message_through(),
                    )
                }),
            _ => Err(invalid_request()),
        }
    }
    .await;
    let through = match through {
        Ok(through) => through,
        Err(response) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                response,
            )
            .await
        }
    };
    // A caller without Get is answered from the review context, or with the
    // thread alone while none is readable.
    let thread_view = authorize(
        &service.registry,
        &action,
        &claims,
        Some(authority.common.access_profile()),
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
        Some(id),
        PartySelection::Exact(authority.party),
    )
    .is_none();
    match mutations
        .proposal_mark_messages_read(id, &authority, through, thread_view, &correlation)
        .await
    {
        Ok(Some(thread)) => return json_response(thread, None),
        Ok(None) => {}
        Err(MutationError::MembershipPreconditionFailed) => {
            return concealed(FailedCheck::Membership)
        }
        Err(MutationError::PreconditionFailed) => return concealed(FailedCheck::Visibility),
        Err(error) => return proposal_target_problem(error),
    }
    caller_view(
        service.clone(),
        &action,
        id,
        &claims,
        &headers,
        &authority,
        &correlation,
    )
    .await
}
