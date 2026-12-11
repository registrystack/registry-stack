// SPDX-License-Identifier: Apache-2.0
use super::*;

pub(crate) struct FormMutation<'a> {
    pub id: &'a str,
    pub values: Map<String, Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AddFormBody {
    input: Map<String, Value>,
}

pub(in crate::api) async fn add_form(
    State(service): State<Arc<HttpService>>,
    Path((id, form_id)): Path<(String, String)>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let id = match Uuid::parse_str(&id) {
        Ok(id) if !id.is_nil() => id,
        _ => return concealed(FailedCheck::Visibility),
    };
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let (action, mut authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        ProposalOperation::Add,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    if let Err(response) = bind_proposal_acting_for(
        &service,
        mutations,
        &mut authority,
        &claims,
        &headers,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        return response;
    }
    if let Err(error) = mutations.proposal_visible(id, &authority).await {
        return answers::visibility_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            error,
        )
        .await;
    }
    let request = async {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Err(concealed(FailedCheck::Visibility));
        };
        if !proposal.additional_forms.contains_key(&form_id) {
            return Err(proposal_problem(MutationError::FormUndeclared));
        }
        if !authority
            .permission(proposal)
            .is_some_and(|grant| grant.writable_forms.contains(&form_id))
        {
            return Err(profile_not_authorized(FailedCheck::AccessProfile));
        }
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
        if !value.get("input").is_some_and(Value::is_object) {
            return Err(invalid_request_at(
                &crate::problem_location::RequestLocation::input(),
            ));
        }
        let body: AddFormBody = serde_json::from_value(value).map_err(|_| invalid_request())?;
        Ok((key, etag, body.input))
    }
    .await;
    let (key, etag, values) = match request {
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
            operation: ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add),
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
            form: Some(FormMutation {
                id: &form_id,
                values,
            }),
            answer: None,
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
