// SPDX-License-Identifier: Apache-2.0
//! Service-only mandate checks against a signed party selection.

use super::*;
use crate::auth::{authentication_refused, invalid_context, CallContextBinding};
use crate::model::CompiledMandateCheck;
use registry_platform_authcommon::RefusalNote;
use registry_platform_oidc::call_context::ForwardedCallContext;
use registry_platform_oidc::mandate::{MandateBasis, MandateCheckRequest, MAX_REQUEST_BYTES};
use registry_platform_oidc::ActorKind;

/// One service profile admits the entire request. Only a verified person
/// context permits a probe, and the compact token stays at the HTTP boundary.
pub struct AdmittedMandateCheck {
    pub(crate) claims: VerifiedRequestClaims,
    pub(crate) profile: String,
    pub(crate) request: MandateCheckRequest,
    pub(crate) context: Option<(ForwardedCallContext, Arc<str>)>,
    pub(crate) correlation: RequestCorrelation,
}

pub(super) async fn check(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    binding: Option<Extension<CallContextBinding>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if claims.actor_kind() != Some(ActorKind::Service) {
        return authentication_refused(RefusalNote::new(FailedCheck::ActorKind));
    }
    // Before admission only the service identity is trusted. Never project
    // the requested source or any forwarded facts into a refusal.
    let refuse = async |response: Response| {
        let refusal = RecordReadRefusal {
            refusal_reason: None,
            method: crate::model::HttpMethod::Post,
            operation_id: crate::audit::MANDATE_CHECK_OPERATION.to_owned(),
            target_record: None,
            principal: claims.principal().map(str::to_owned),
            caller_issuer: claims.caller_issuer().map(str::to_owned),
            audit_context: crate::audit::RequestAuditContext::from_claims(&claims),
            selected_access_profile: None,
            purpose_present: claims.purpose().is_some(),
            acting_for: None,
            party_basis: None,
            correlation: correlation.clone(),
        };
        match service.records.refusal(refusal).await {
            Ok(()) => response,
            Err(_) => fixed_problem(ProblemCode::ServiceUnavailable),
        }
    };
    if query.is_some_and(|query| !query.is_empty())
        || !single_content_type(&headers, "application/json")
    {
        return refuse(invalid_request()).await;
    }
    let Ok(bytes) = to_bytes(body, MAX_REQUEST_BYTES).await else {
        return refuse(invalid_request()).await;
    };
    let Ok(mut request) = MandateCheckRequest::parse(&bytes) else {
        return refuse(invalid_request()).await;
    };

    let profile = match admit_profile(&service.registry, &claims, |grant| {
        grant.sources.contains(request.mandate_source.as_str())
    }) {
        Ok(profile) => profile.to_owned(),
        Err(check) => return refuse(profile_not_authorized(check)).await,
    };

    let context = match request.basis {
        MandateBasis::ServiceStated => None,
        MandateBasis::PersonContext => {
            let Some(token) = request.context.take() else {
                return refuse(fixed_problem(ProblemCode::CallContextRequired)).await;
            };
            let Some(Extension((verifier, register))) = binding else {
                return refuse(fixed_problem(ProblemCode::ServiceUnavailable)).await;
            };
            let context =
                match verifier.verify_forwarded_token_at(&token, chrono::Utc::now().timestamp()) {
                    Ok(context) => context,
                    Err(error) => return refuse(invalid_context(error)).await,
                };
            if let Err(error) = context.match_mandate_request(
                &register,
                &request.actor.issuer,
                &request.actor.subject,
                &request.party.to_string(),
            ) {
                return refuse(invalid_context(error)).await;
            }
            Some((context, register))
        }
    };
    let check = AdmittedMandateCheck {
        claims,
        profile,
        request,
        context,
        correlation,
    };
    match service.records.check_mandate(check).await {
        Ok(answer) => Json(answer).into_response(),
        Err(_) => fixed_problem(ProblemCode::ServiceUnavailable),
    }
}

pub(super) fn visible(
    registry: &CompiledRegistry,
    claims: &VerifiedRequestClaims,
    options: &QueryOptions,
) -> bool {
    let admitted = admit_profile(registry, claims, |grant| {
        options
            .access_profile()
            .is_none_or(|selected| selected == &grant.profile.id)
    });
    if matches!(admitted, Err(FailedCheck::Scope)) {
        claims.clear_declared_scope();
    }
    admitted.is_ok()
}

fn admit_profile<'a>(
    registry: &'a CompiledRegistry,
    claims: &VerifiedRequestClaims,
    matches: impl Fn(&CompiledMandateCheck) -> bool,
) -> Result<&'a str, FailedCheck> {
    let mut failed = FailedCheck::AccessProfile;
    for grant in &registry.access().mandate_checks {
        if !matches(grant) || !claims.reaches_profile(&grant.profile.id) {
            continue;
        }
        claims.clear_declared_scope();
        match authorize_profile_claims(&grant.profile, claims) {
            Ok(_) => return Ok(&grant.profile.id),
            Err(refusal) => failed = refusal.check,
        }
    }
    Err(failed)
}
