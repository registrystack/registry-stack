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
            access_headers: None,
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

/// Audit a refusal after admission. A hidden Proposal keeps the same concealed
/// `404` as an unknown one. A failed mandate recheck keeps its typed `403`.
pub(super) async fn visibility_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    authority: &ProposalAuthority,
    method: HttpMethod,
    correlation: &RequestCorrelation,
    error: MutationError,
) -> Response {
    match error {
        MutationError::ActingForNotApplicable
        | MutationError::ActingForNotHeld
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::test_support;
    use crate::postgres::{
        ConnectionConfig, ExpectedRegistryIdentity, PoolBounds, PostgresRecordMutationService,
        RegistryLockKey,
    };
    use registry_platform_audit::AuditProfile;
    use std::time::Duration;
    use tower::ServiceExt;

    fn stated_owner(
        operation: ProposalOperation,
        party: Uuid,
    ) -> (CompiledRegistry, ProposalAuthority) {
        let mut project = registry_platform_yaml::Reader::new("registry.yaml")
            .decode::<Value>(
                include_bytes!(
                    "../../../../../products/breg/examples/household-head/registry.yaml"
                ),
                &registry_platform_yaml::Expect::one(&crate::contract::PROJECT_FORMAT),
            )
            .unwrap()
            .value;
        project["reviewAuthorities"] =
            json!({"reviewer":{"protocol":"id.registrystack.org/protocols/review/v1"}});
        let proposal = &mut project["actions"]["propose-application"]["execution"]["proposal"];
        proposal["review"] = json!({"type":"required","authority":"reviewer","source":"applications","policy":{"id":"review"}});
        proposal["attachments"] = json!([{"id":"file","required":false,"maximumBytes":64,
            "contentTypes":["text/plain"],"classification":"restricted"}]);
        proposal["additions"] = json!({"id":"extra","maximumBytes":64,"maximumCount":2,
            "contentTypes":["text/plain"],"classification":"restricted"});
        proposal["additionalForms"] = json!({"details":{"inputs":[
            {"id":"confirmed","type":"boolean","classification":"restricted"}]}});
        let profile = &mut project["accessProfiles"]["household-head"];
        profile["actorKind"] = json!("service");
        profile["requesterClients"] = json!(["client"]);
        let permissions = &mut profile["permissions"];
        permissions["records"] = json!([]);
        permissions["actions"][0]["actingFor"] = json!({"sourceLabel":"filing"});
        let grant = &mut permissions["proposals"][0];
        grant["operations"] = json!(["get", "edit", "add"]);
        grant["actingFor"] = json!({"sourceLabel":"applications"});
        grant["writableAttachments"] = json!(["file", "extra"]);
        grant["writableForms"] = json!(["details"]);
        let project = crate::parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let claims = VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            ["registry:households:act".to_owned()].into(),
            None,
            BTreeMap::new(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Service),
            Some("client".into()),
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        let authority = resolve_proposal_grant(
            &registry,
            &registry.actions().actions[0],
            &claims,
            Some("household-head"),
            ProposalAuthorityOperation::Lifecycle(operation),
            Some(Uuid::new_v4()),
            PartySelection::Proposal {
                owner: true,
                subject: false,
            },
        )
        .unwrap()
        .into_authority(Some(&PartyBinding::stated(party, "actor")))
        .unwrap();
        (registry, authority)
    }

    async fn assert_recheck_refusal(method: HttpMethod, form: bool) {
        let party = Uuid::new_v4();
        let operation = if method == HttpMethod::Post {
            ProposalOperation::Add
        } else {
            ProposalOperation::Edit
        };
        let (registry, authority) = stated_owner(operation, party);
        let duration = Duration::from_secs(1);
        // The visibility check has already returned. Refusal audit needs no connection.
        let mut config = tokio_postgres::Config::new();
        config.user("test").dbname("test");
        let pool = ConnectionConfig::plaintext_config(
            config,
            PoolBounds::new(1, duration, duration, duration).unwrap(),
        )
        .unwrap()
        .build_pool()
        .unwrap();
        let (audit, capture) = test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![9; 32].into()).unwrap(),
        );
        let scope = Uuid::new_v4().to_string();
        let run = audit
            .profile()
            .key_hasher()
            .audit_reference_hash("breg-run-v1", &scope, "run")
            .unwrap();
        let mutations = Arc::new(PostgresRecordMutationService::new(
            pool,
            Arc::new(registry),
            ExpectedRegistryIdentity {
                package_id: "test".into(),
                database_id: "test".into(),
                package_digest: "package-digest".into(),
                activation_id: scope,
                schema_fingerprint: "schema-fingerprint".into(),
            },
            "test",
            RegistryLockKey::derive("test").unwrap(),
            duration,
            audit,
        ));
        let app = Router::new()
            .route(
                "/",
                axum::routing::any(move || async move {
                    acting_for::mark_acting_for_binding(party, Some("actor"));
                    let correlation = RequestCorrelation::breg_created();
                    let error = MutationError::ActingForNotHeld;
                    if form {
                        visibility_refusal(&mutations, &authority, method, &correlation, error)
                            .await
                    } else {
                        crate::api::attachments::visibility_refusal(
                            &mutations,
                            &authority,
                            method,
                            &correlation,
                            error,
                        )
                        .await
                    }
                }),
            )
            .route_layer(middleware::from_fn(acting_for::enforce_acting_for_header));
        let request = || {
            axum::http::Request::builder()
                .header("registry-acting-for", party.to_string())
                .header("registry-acting-for-actor", "actor")
                .header("registry-run-id", "run")
                .header("registry-run-step", "file")
                .header("registry-run-attempt", "2")
                .body(Body::empty())
                .unwrap()
        };
        let refused = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(refused.into_body(), 4096).await.unwrap();
        assert!(parse_json_strict(&body).unwrap()["code"] == "acting-for.not-held");
        let entries = capture.entries();
        assert_eq!(entries.len(), 1, "one refusal audit");
        let record = &entries[0]["record"];
        assert!(record["phase"] == "refusal");
        assert!(record["method"] == json!(method));
        assert!(record["basis"] == "service-stated");
        assert!(record["selectedAccessProfile"] == "household-head");
        assert!(record["sourceLabel"] == "applications");
        assert!(record["runReference"] == run);
        assert!(record["runStep"] == "file" && record["runAttempt"] == 2);
        capture.fail_after(0);
        let unavailable = app.oneshot(request()).await.unwrap();
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(unavailable.into_body(), 4096).await.unwrap();
        assert!(parse_json_strict(&body).unwrap()["code"] == "source.unavailable");
        assert_eq!(capture.entries().len(), 1);
    }

    #[tokio::test]
    async fn attachment_mandate_recheck_audits_before_answering() {
        for method in [HttpMethod::Patch, HttpMethod::Delete, HttpMethod::Post] {
            assert_recheck_refusal(method, false).await;
        }
    }

    #[tokio::test]
    async fn form_mandate_recheck_audits_before_answering() {
        assert_recheck_refusal(HttpMethod::Post, true).await;
    }
}
