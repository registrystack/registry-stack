// SPDX-License-Identifier: Apache-2.0
//! Applicant answers use the same admission, ETag and receipt boundary as other commands.
use super::*;
use crate::review_store::asks::{AnswerBody, AnswerMutation};

#[allow(clippy::too_many_arguments)]
pub(in crate::api) async fn answer(
    State(service): State<Arc<HttpService>>,
    Path((id, ask)): Path<(String, String)>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let (Ok(id), Ok(ask_id)) = (Uuid::parse_str(&id), Uuid::parse_str(&ask)) else {
        return concealed(FailedCheck::Visibility);
    };
    if id.is_nil() || ask_id.is_nil() {
        return concealed(FailedCheck::Visibility);
    }
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let (action, authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        ProposalOperation::Answer,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    if let Err(error) = mutations.proposal_visible(id, &authority).await {
        return visibility_refusal(mutations, &authority, HttpMethod::Post, &correlation, error)
            .await;
    }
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
        if value.get("text").is_some_and(|text| !text.is_string()) {
            return Err(invalid_request_at(
                &crate::problem_location::RequestLocation::proposal_answer_text(),
            ));
        }
        let answer: AnswerBody = serde_path_to_error::deserialize(value).map_err(|error| {
            match error.path().iter().next() {
                Some(serde_path_to_error::Segment::Map { key }) if key == "additions" => {
                    invalid_request_at(
                        &crate::problem_location::RequestLocation::proposal_answer_additions(),
                    )
                }
                Some(serde_path_to_error::Segment::Map { key }) if key == "formEntries" => {
                    invalid_request_at(
                        &crate::problem_location::RequestLocation::proposal_answer_form_entries(),
                    )
                }
                _ => invalid_request(),
            }
        })?;
        Ok((key, etag, answer))
    }
    .await;
    let (key, etag, body) = match refusal {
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
    match mutations
        .proposal_mutation(ProposalMutationInput {
            action_id: &action.id,
            proposal_id: Some(id),
            operation: ProposalAuthorityOperation::Lifecycle(ProposalOperation::Answer),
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
            answer: Some(AnswerMutation { ask_id, body }),
            message: None,
            correlation: &correlation,
            human_identity: claims.human_identity(),
            claims: Some(&claims),
        })
        .await
    {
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

/// The answer to a caller the Proposal is hidden from after admission: the
/// same concealed `404` as for an unknown Proposal, audited as a refusal.
pub(super) async fn visibility_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    authority: &ProposalAuthority,
    method: HttpMethod,
    correlation: &RequestCorrelation,
    error: MutationError,
) -> Response {
    match error {
        MutationError::ActingForNotApplicable
        | MutationError::PreconditionFailed
        | MutationError::AuthorizationRefused(_)
        | MutationError::MembershipPreconditionFailed => {
            let response = match error {
                MutationError::MembershipPreconditionFailed => concealed(FailedCheck::Membership),
                MutationError::PreconditionFailed => concealed(FailedCheck::Visibility),
                error => proposal_target_problem(error),
            };
            admitted_http_refusal(mutations, authority, method, correlation, response).await
        }
        error => proposal_problem(error),
    }
}
