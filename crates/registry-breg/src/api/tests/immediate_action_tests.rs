// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::acting_for::ACTING_FOR_HEADER;
use crate::action_continuation::PublishedContinuations;
use crate::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use crate::compiler::{compile_project, CompileProfile};
use crate::contract::parse_project_yaml;
use crate::cursor::CursorCodec;
use crate::model::{CompiledAction, CompiledRegistry, HttpMethod};
use crate::mutation::ActionIntent;
use crate::postgres::{
    ConnectionConfig, ExpectedRegistryIdentity, PoolBounds, PostgresRecordMutationService,
    RegistryLockKey,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use std::time::{Duration, Instant};
use tower::ServiceExt;
use zeroize::Zeroizing;

#[path = "client_metadata_tests.rs"]
mod client_metadata_tests;

const PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: action-admission, version: "1", defaultLanguage: en, canonicalBaseIri: https://action-admission.example.test}
datasets: {test-dataset: {}}
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: label, type: string, maximumLength: 40, required: true, classification: restricted}
      - {id: region, type: string, maximumLength: 20, required: true, classification: internal}
actions:
  rename-case:
    execution: {mode: immediate}
    inputs:
      - {id: case-ref, apiName: caseId, type: reference, target: case, required: true, classification: restricted}
      - {id: case-label, apiName: newLabel, type: string, maximumLength: 40, required: true, classification: restricted}
    plan:
      type: fixed
      effects:
        - id: renamed
          target: {fromInput: case-ref}
          operation: patch
          set: {label: {fromInput: case-label}}
accessProfiles:
  registrar:
    default: true
    principalClaim: registry_principal
    requiredScopes: [case.rename]
    requiredPurposes: [case-management]
    permissions:
      actions:
        - action: rename-case
          operations: [invoke]
          targets:
            - recordType: case
              rowBoundaries: [{field: region, claim: regions, operator: in}]
          results: [renamed]
  supervisor:
    principalClaim: registry_principal
    requiredScopes: [case.supervise]
    requiredPurposes: [case-management]
    permissions:
      actions:
        - action: rename-case
          operations: [invoke]
          targets: [{recordType: case, rowBoundaries: unrestricted}]
          results: []
  client-human:
    principalClaim: registry_principal
    actorKind: human
    requesterClients: [agent-client]
    requiredScopes: [case.rename]
    requiredPurposes: [case-management]
    permissions:
      actions:
        - action: rename-case
          operations: [invoke]
          targets:
            - recordType: case
              rowBoundaries: [{field: region, claim: regions, operator: in}]
          results: [renamed]
"#;

/// Profiles are held sorted by id, so tests address one by its id.
fn profile_position(project: &crate::RegistryProject, id: &str) -> usize {
    project
        .access_profiles
        .iter()
        .position(|profile| profile.id == id)
        .unwrap()
}

fn compiled() -> Arc<CompiledRegistry> {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("action fixture parses");
    Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("action fixture compiles"),
    )
}

#[tokio::test]
async fn internal_hook_profile_is_excluded_from_action_invoke_http_authority() {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).expect("action fixture parses");
    project.package = Some(crate::contract::PackageIdentitySource {
        source_revision: "action-admission-hook-fixture".to_owned(),
    });
    project.entities[0].hooks.push(
        serde_json::from_value(json!({
            "id": "case-created",
            "phase": "after",
            "trigger": "created",
            "principal": "hook-worker",
            "projection": ["label"],
            "handler": {"type": "url", "destinationId": "case-events"}
        }))
        .expect("hook declaration parses"),
    );
    project.access_profiles.push(
        serde_json::from_value(json!({
            "id": "hook-worker",
            "principalClaim": "registry_principal",
            "requiredScopes": "unrestricted",
            "permissions": {"actions": [{
                "action": "rename-case",
                "operations": ["invoke"],
                "targets": [{
                    "recordType": "case",
                    "rowBoundaries": "unrestricted"
                }],
                "results": ["renamed"]
            }]}
        }))
        .expect("hook profile parses"),
    );
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("hook project compiles"),
    );
    let service = Arc::new(service_for(Arc::clone(&registry), true));
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .expect("Invoke route compiles");
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.to_owned()]);
    verifier.allowed_clients = vec!["agent-client".to_owned()];
    let authenticator = Arc::new(
        RegistryAuthenticator::new(
            &registry,
            verifier,
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
            AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".to_owned())),
        )
        .expect("omitted issuer profile list is valid"),
    );
    let app = crate::api::authenticated_router(service, authenticator);
    let send = |token: String, profile: &str| {
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("{}?accessProfile={profile}", route.path))
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("Action request builds");
        app.clone().oneshot(request)
    };

    let ordinary = idp.mint_token(json!({
        "aud": audience,
        "sub": "ordinary-registrar",
        "azp": "agent-client",
        "registry_principal": "00000000-0000-4000-8000-000000000001",
        "registry_purpose": "case-management",
        "regions": ["north"],
        "scope": "case.rename"
    }));
    // An admitted caller reaches input validation before any mutation.
    let admitted = send(ordinary, "registrar").await.expect("router responds");
    assert_eq!(admitted.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let hook = idp.mint_token(json!({
        "aud": audience,
        "sub": "hook-caller",
        "azp": "agent-client",
        "registry_principal": "00000000-0000-4000-8000-000000000002",
        "scope": "hook.invoke"
    }));
    let denied = send(hook, "hook-worker").await.expect("router responds");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(denied.into_body(), 4096)
        .await
        .expect("read refusal");
    let problem: Value = serde_json::from_slice(&body).expect("problem response");
    assert_eq!(problem["code"], "profile.not-authorized");
}

fn task_action_registry() -> Arc<CompiledRegistry> {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    project.access_profiles.push(serde_json::from_value(json!({
        "id":"task-invoker", "principalClaim":"registry_principal", "actorKind":"agent",
        "requesterClients":["agent-client"], "requiredScopes":["case.rename"],
        "requiredPurposes":["case-management"], "taskGrant":{"sourceIssuer":"https://casework.example"},
        "permissions":{"actions":[{"action":"rename-case","operations":["invoke"],
            "targets":[{"recordType":"case","rowBoundaries":[{"field":"region","claim":"grantRegion","operator":"equals"}]}],
            "results":["renamed"]}]}
    })).unwrap());
    Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap())
}

#[tokio::test]
async fn task_granted_invoke_uses_exact_action_scope_and_frozen_subjects() {
    let registry = task_action_registry();
    assert!(registry
        .entities()
        .values()
        .flat_map(|entity| entity.access_profiles.values())
        .all(|profile| profile.task_grant.is_none()));
    assert_eq!(
        crate::task_grant::required_source_issuers(&registry),
        BTreeSet::from(["https://casework.example"]),
        "Action-only grants require their startup status binding"
    );
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = json!({"aud":audience,"sub":"citizen","azp":"agent-client","registry_principal":"citizen",
        "registry_actor_kind":"agent","registry_purpose":"case-management","scope":"case.rename",
        "registry_grant_id":"00000000-0000-4000-8000-0000000000bb","registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":audience,"registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":[{"collection":"action:rename-case","operations":["invoke"]}]},
        "identity":{"grantRegion":"north"},"grantRegion":"south"});
    let claims = auth
        .authenticate(&idp.mint_token(token.clone()))
        .await
        .unwrap();
    let service = service_for(registry.clone(), true);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let options = QueryOptions::parse(Some("accessProfile=task-invoker"), false).unwrap();
    let surface = authorize_action(&service, route, &claims, &options).unwrap();
    assert_eq!(
        surface.context.target_authority()["case"][0].values(),
        &BTreeSet::from(["north".into()])
    );
    assert_eq!(
        surface.context.task_grant().unwrap().subjects()["grantRegion"],
        "north"
    );
    assert_eq!(
        authorize_action(&service, route, &claims, &QueryOptions::default())
            .expect("selection by fit chooses the sole admitting task-invoker profile")
            .context
            .selected_profile(),
        "task-invoker"
    );
    let ordinary = QueryOptions::parse(Some("accessProfile=registrar"), false).unwrap();
    assert!(
        authorize_action(&service, route, &claims, &ordinary).is_none(),
        "ordinary profile cannot accept task authority"
    );
    for (collection, operation) in [
        ("action:other", "invoke"),
        ("action:rename-case", "start"),
        ("cases", "patch"),
    ] {
        let mut wrong = token.clone();
        wrong["registry_grant_bounds"]["permissions"] =
            json!([{"collection":collection,"operations":[operation]}]);
        let claims = auth.authenticate(&idp.mint_token(wrong)).await.unwrap();
        assert!(authorize_action(&service, route, &claims, &options).is_none());
    }
    let mut wrong_issuer = token.clone();
    wrong_issuer["registry_grant_source_issuer"] = json!("https://other.example");
    let wrong = auth
        .authenticate(&idp.mint_token(wrong_issuer))
        .await
        .unwrap();
    assert!(authorize_action(&service, route, &wrong, &options).is_none());
    let mut missing_subject = token;
    missing_subject["identity"] = json!({"other":"north"});
    let missing = auth
        .authenticate(&idp.mint_token(missing_subject))
        .await
        .unwrap();
    assert!(authorize_action(&service, route, &missing, &options).is_none());

    // The service must check live task status before trying this unavailable pool.
    let checker = Arc::new(RefusedTaskStatus(std::sync::atomic::AtomicUsize::new(0)));
    let mutations = (**service.mutations.as_ref().unwrap())
        .clone()
        .with_task_status(checker.clone());
    for _ in 0..2 {
        let correlation = crate::correlation::RequestCorrelation::breg_created();
        let result = mutations
            .invoke_action(ImmediateActionInput {
                route_id: &route.id,
                action_id: &route.action_id,
                idempotency_key: "task-status-before-pool",
                context: &surface.context,
                input: Map::new(),
                preconditions: BTreeMap::new(),
                attachments: Vec::new(),
                body_bytes: 2,
                correlation: &correlation,
            })
            .await;
        assert!(matches!(
            result,
            Err(crate::mutation::MutationError::PreconditionFailed)
        ));
    }
    assert_eq!(
        checker.0.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "positive or negative status cannot be reused across invocations"
    );
}

struct RefusedTaskStatus(std::sync::atomic::AtomicUsize);
impl crate::task_grant::TaskGrantStatusChecker for RefusedTaskStatus {
    fn check<'a>(
        &'a self,
        _: &'a crate::task_grant::TaskGrantBinding,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), crate::task_grant::TaskGrantError>>
                + Send
                + 'a,
        >,
    > {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err(crate::task_grant::TaskGrantError::Refused) })
    }
}

#[test]
fn standing_agent_cannot_use_an_untyped_immediate_profile() {
    let registry = compiled();
    let service = service_for(registry.clone(), true);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let agent = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    )
    .with_contextual_authority(
        Some(registry_platform_oidc::ActorKind::Agent),
        None,
        None,
        None,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(authorize_action(&service, route, &agent, &QueryOptions::default()).is_none());
}

#[tokio::test]
async fn proposal_task_scopes_and_standing_agent_draft_and_context_permissions_are_exact() {
    use crate::{model::ProposalOperation, postgres::ProposalAuthorityOperation};
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    let mut proposed = project.actions[0].clone();
    proposed.id = "propose-rename".into();
    proposed.execution=serde_json::from_value(json!({"mode":"proposal","proposal":{"review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"}}})).unwrap();
    project.actions.push(proposed);
    let mut task_profile = json!({"id":"task-proposer","principalClaim":"registry_principal","actorKind":"agent","requesterClients":["agent-client"],
        "requiredScopes":["case.rename"],"requiredPurposes":["case-management"],"taskGrant":{"sourceIssuer":"https://casework.example"},
        "permissions":{"actions":[{"action":"propose-rename","operations":["start"],"targets":[{"recordType":"case","rowBoundaries":[{"field":"region","claim":"grantRegion","operator":"equals"}]}]}],
            "proposals":[{"action":"propose-rename","operations":["get","list","edit","submit","revise","cancel","apply","rebase","retry","get-review-status"],"party":"owner",
                "readableInputs":["case-ref","case-label"],
                "targets":[{"recordType":"case","rowBoundaries":[{"field":"region","claim":"grantRegion","operator":"equals"}]}]}]}});
    project
        .access_profiles
        .push(serde_json::from_value(task_profile.clone()).unwrap());
    task_profile["id"] = json!("standing-proposer");
    task_profile.as_object_mut().unwrap().remove("taskGrant");
    task_profile["permissions"]["proposals"][0]["operations"] = json!(["edit"]);
    task_profile["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableInputs");
    project
        .access_profiles
        .push(serde_json::from_value(task_profile).unwrap());
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let mut proposal_only = project.clone();
    for profile in &mut proposal_only.access_profiles {
        if profile.id == "task-proposer" {
            profile.permissions.actions.clear();
        }
    }
    let proposal_only = compile_project(&proposal_only, &[], CompileProfile::Authoring).unwrap();
    assert_eq!(
        crate::task_grant::required_source_issuers(&proposal_only),
        BTreeSet::from(["https://casework.example"]),
        "Proposal-only grants require their startup status binding"
    );
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "propose-rename")
        .unwrap();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = json!({"aud":audience,"sub":"citizen","azp":"agent-client","registry_principal":"citizen","registry_actor_kind":"agent",
        "registry_purpose":"case-management","scope":"case.rename","registry_grant_id":"00000000-0000-4000-8000-0000000000bb",
        "registry_approver":"h:approver","registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":audience,"registry_grant_exp":now+600,"exp":now+900,"identity":{"grantRegion":"north"},
        "registry_grant_bounds":{"type":"breg","permissions":[{"collection":"action:propose-rename","operations":["start"]}]}});
    let start = auth
        .authenticate(&idp.mint_token(token.clone()))
        .await
        .unwrap();
    let admit = |claims: &VerifiedRequestClaims, profile: &str, operation, id| {
        super::super::proposals::authorize(
            &registry,
            action,
            claims,
            Some(profile),
            operation,
            id,
            super::super::proposals::PartySelection::Any,
        )
    };
    assert!(admit(
        &start,
        "task-proposer",
        ProposalAuthorityOperation::Start,
        None
    )
    .is_some());
    let proposal_id = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let other = Uuid::parse_str("00000000-0000-4000-8000-000000000002").unwrap();
    assert!(admit(
        &start,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit),
        Some(proposal_id)
    )
    .is_none());
    let mut lifecycle_token = token.clone();
    lifecycle_token["registry_grant_bounds"]["permissions"] =
        json!([{"collection":format!("proposal:{proposal_id}"),"operations":["submit","list"]}]);
    let lifecycle = auth
        .authenticate(&idp.mint_token(lifecycle_token.clone()))
        .await
        .unwrap();
    assert!(admit(
        &lifecycle,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit),
        Some(proposal_id)
    )
    .is_some());
    assert!(admit(
        &lifecycle,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit),
        Some(other)
    )
    .is_none());
    assert!(admit(
        &lifecycle,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply),
        Some(proposal_id)
    )
    .is_none());
    let list = admit(
        &lifecycle,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::List),
        None,
    )
    .unwrap();
    assert_eq!(list.proposal_scope, Some(BTreeSet::from([proposal_id])));
    lifecycle_token["registry_grant_source_issuer"] = json!("https://other.example");
    let wrong = auth
        .authenticate(&idp.mint_token(lifecycle_token))
        .await
        .unwrap();
    assert!(admit(
        &wrong,
        "task-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit),
        Some(proposal_id)
    )
    .is_none());
    let mut standing = token;
    standing
        .as_object_mut()
        .unwrap()
        .retain(|name, _| !name.starts_with("registry_grant_") && name != "registry_approver");
    standing["grantRegion"] = json!("north");
    let standing = auth.authenticate(&idp.mint_token(standing)).await.unwrap();
    assert!(standing.actor_subject().is_none() && standing.grant().is_none());
    assert!(admit(
        &standing,
        "standing-proposer",
        ProposalAuthorityOperation::Start,
        None
    )
    .is_some());
    assert!(admit(
        &standing,
        "standing-proposer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit),
        Some(proposal_id)
    )
    .is_some());
    let discovery = service_for(Arc::new(registry.clone()), true);
    let selected = QueryOptions::parse(Some("accessProfile=standing-proposer"), false).unwrap();
    assert!(
        visible_actions(&discovery, &standing, &selected)
            .iter()
            .any(|surface| surface.action.id == "propose-rename"
                && surface.route.operation == Operation::Start),
        "the permitted draft Start is also discoverable"
    );
    for operation in [
        ProposalOperation::Get,
        ProposalOperation::List,
        ProposalOperation::Submit,
        ProposalOperation::Apply,
    ] {
        assert!(admit(
            &standing,
            "standing-proposer",
            ProposalAuthorityOperation::Lifecycle(operation),
            Some(proposal_id)
        )
        .is_none());
    }
}

#[test]
fn delegated_standing_agent_reads_only_its_bounded_review_context() {
    use crate::{model::ProposalOperation, postgres::ProposalAuthorityOperation};

    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    let mut proposed = project.actions[0].clone();
    proposed.id = "propose-rename".into();
    proposed.execution = serde_json::from_value(json!({
        "mode":"proposal",
        "proposal":{
            "review":{"type":"none"},
            "application":{"mode":"manual"},
            "retention":{"mode":"retain"},
            "reviewContext":{
                "id":"rename-context",
                "fields":{
                    "currentLabel":{"type":"record","input":"case-ref","field":"label"},
                    "proposedLabel":{"type":"input","input":"case-label"}
                }
            }
        }
    }))
    .unwrap();
    project.actions.push(proposed);
    {
        let at = profile_position(&project, "registrar");
        &mut project.access_profiles[at]
    }
    .permissions
    .actions
    .push(
        serde_json::from_value(json!({
            "action":"propose-rename",
            "operations":["start"],
            "targets":[{
                "recordType":"case",
                "rowBoundaries":[{"field":"region","claim":"regions","operator":"in"}]
            }]
        }))
        .unwrap(),
    );
    project.access_profiles.push(
        serde_json::from_value(json!({
            "id":"casework-source-reader",
            "principalClaim":"registry_principal",
            "actorKind":"agent",
            "requesterClients":["casework-source-reader"],
            "requiredScopes":["case.review"],
            "requiredPurposes":["case-management"],
            "permissions":{
                "records":[{
                    "recordType":"case",
                    "operations":["get"],
                    "readableFields":["label"],
                    "rowBoundaries":[{"field":"region","claim":"regions","operator":"in"}]
                }],
                "proposals":[{
                    "action":"propose-rename",
                    "operations":["get-review-context"],
                    "readableContextFields":["currentLabel","proposedLabel"],
                    "targets":[{
                        "recordType":"case",
                        "rowBoundaries":[{"field":"region","claim":"regions","operator":"in"}]
                    }]
                }]
            }
        }))
        .unwrap(),
    );
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "propose-rename")
        .unwrap();
    let delegated = claims(
        "registry_principal",
        ["case.review"],
        Some("case-management"),
        true,
    )
    .with_contextual_authority(
        Some(registry_platform_oidc::ActorKind::Agent),
        Some("casework-source-reader".into()),
        Some("00000000-0000-4000-8000-0000000000c7".into()),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let admit = |claims: &VerifiedRequestClaims, operation| {
        super::super::proposals::authorize(
            &registry,
            action,
            claims,
            Some("casework-source-reader"),
            ProposalAuthorityOperation::Lifecycle(operation),
            Some(Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap()),
            super::super::proposals::PartySelection::Any,
        )
    };
    let authority = admit(&delegated, ProposalOperation::GetReviewContext)
        .expect("verified delegated actor receives bounded context authority");
    assert!(
        delegated.human_identity().is_none(),
        "agent disclosure is not evidence of human viewing or approval"
    );
    assert_eq!(
        authority.operation,
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
    );
    for operation in [
        ProposalOperation::Get,
        ProposalOperation::List,
        ProposalOperation::Edit,
        ProposalOperation::Submit,
        ProposalOperation::Apply,
    ] {
        assert!(admit(&delegated, operation).is_none(), "{operation:?}");
    }

    let direct_agent = claims(
        "registry_principal",
        ["case.review"],
        Some("case-management"),
        true,
    )
    .with_contextual_authority(
        Some(registry_platform_oidc::ActorKind::Agent),
        Some("casework-source-reader".into()),
        None,
        None,
        BTreeMap::new(),
    )
    .unwrap();
    assert!(admit(&direct_agent, ProposalOperation::GetReviewContext).is_none());

    for (label, scopes, purpose, client, boundary) in [
        (
            "purpose missing",
            vec!["case.review"],
            None,
            "casework-source-reader",
            true,
        ),
        (
            "purpose mismatched",
            vec!["case.review"],
            Some("other-purpose"),
            "casework-source-reader",
            true,
        ),
        (
            "scope missing",
            vec![],
            Some("case-management"),
            "casework-source-reader",
            true,
        ),
        (
            "foreign trusted actor client",
            vec!["case.review"],
            Some("case-management"),
            "other-source-reader",
            true,
        ),
        (
            "row claim missing",
            vec!["case.review"],
            Some("case-management"),
            "casework-source-reader",
            false,
        ),
    ] {
        let claims = VerifiedRequestClaims::authenticated(
            "registry_principal",
            "synthetic-registrar",
            scopes.into_iter().map(str::to_owned).collect(),
            purpose.map(str::to_owned),
            if boundary {
                BTreeMap::from([(
                    "regions".to_owned(),
                    VerifiedClaimValue::direct_string_set(["north"]).unwrap(),
                )])
            } else {
                BTreeMap::new()
            },
        )
        .unwrap()
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Agent),
            Some(client.into()),
            Some("00000000-0000-4000-8000-0000000000c7".into()),
            None,
            BTreeMap::new(),
        )
        .unwrap();
        assert!(
            admit(&claims, ProposalOperation::GetReviewContext).is_none(),
            "{label}"
        );
    }
}

#[tokio::test]
async fn signed_task_token_cannot_discover_or_invoke_an_ordinary_immediate_action() {
    let registry = compiled();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.to_owned()]);
    verifier.allowed_clients = vec!["agent-client".to_owned()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".to_owned())),
    )
    .expect("action verifier config is valid");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = idp.mint_token(json!({
        "aud": audience,
        "sub": "citizen-sub",
        "azp": "agent-client",
        "registry_principal": "citizen-sub",
        "registry_actor_kind": "agent",
        "registry_purpose": "case-management",
        "registry_grant_id": "00000000-0000-4000-8000-0000000000bb",
        "registry_approver": "h:synthetic-approver",
        "registry_grant_source_issuer": "https://casework.example",
        "registry_grant_client": "agent-client",
        "registry_grant_resource": audience,
        "registry_grant_exp": now + 600,
        "exp": now + 900,
        "registry_grant_bounds": {"type":"breg","permissions":[{"collection":"cases","operations":["get"]}]},
        "identity": {"tenant": "tenant-a"},
        "scope": "case.rename"
    }));
    let claims = auth
        .authenticate(&token)
        .await
        .expect("signed task token verifies");
    let service = service_for(registry.clone(), true);
    let route = &registry.actions().routes[0];
    assert!(authorize_action(&service, route, &claims, &QueryOptions::default()).is_none());
    assert!(visible_actions(&service, &claims, &QueryOptions::default()).is_empty());
}

#[test]
fn invocation_uses_public_names_and_a_closed_typed_envelope() {
    let registry = compiled();
    let action = &registry.actions().actions[0];
    let body = br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#;
    let parsed = parse_body(&registry, action, ActionRouteKind::Invoke, body).unwrap();
    assert_eq!(parsed.input["case-label"], "Changed");
    assert!(parsed.input.contains_key("case-ref"));
    assert_eq!(parsed.preconditions["case-ref"], "\"opaque\"");

    let command: Value = serde_json::from_slice(body).unwrap();
    let lookup = json!({"lookupReceipt": command});
    let wrapped = serde_json::to_vec(&lookup).unwrap();
    let held = parse_body(&registry, action, ActionRouteKind::Invoke, &wrapped).unwrap();
    assert_eq!(parsed.intent, ActionIntent::Invoke);
    assert_eq!(held.intent, ActionIntent::LookupReceipt);
    let observed = serde_json::to_vec(&json!({"observeReceipt": command})).unwrap();
    let explicit = parse_body(&registry, action, ActionRouteKind::Invoke, &observed).unwrap();
    assert_eq!(explicit.intent, ActionIntent::ObserveReceipt);
    let settlement = serde_json::to_vec(&json!({"settleReceipt":command})).unwrap();
    let settle = parse_body(&registry, action, ActionRouteKind::Invoke, &settlement).unwrap();
    assert_eq!(settle.intent, ActionIntent::SettleReceipt);
    assert_eq!(settle.input, parsed.input);
    assert_eq!(settle.preconditions, parsed.preconditions);
    assert_eq!(explicit.input, parsed.input);
    assert_eq!(explicit.preconditions, parsed.preconditions);
    assert!(parse_action_envelope(
        &registry,
        action,
        ActionRouteKind::Invoke,
        lookup.as_object().unwrap()
    )
    .is_err());
    assert_eq!(held.input, parsed.input);
    assert_eq!(held.preconditions, parsed.preconditions);
    for other in [
        ActionRouteKind::Availability,
        ActionRouteKind::TargetConditions,
    ] {
        assert!(parse_body(&registry, action, other, &wrapped).is_err());
    }
    let mut mixed = command.clone();
    mixed["lookupReceipt"] = command.clone();
    for invalid in [
        mixed,
        json!({"lookupReceipt": lookup}),
        json!({"lookupReceipt": null}),
        json!({"observeReceipt": null}),
        json!({"observeReceipt":command,"lookupReceipt":command}),
        json!({"observeReceipt":lookup}),
        json!({"settleReceipt":lookup}),
        json!({"settleReceipt":command,"input":command["input"]}),
        json!({"settleReceipt":null}),
    ] {
        assert!(parse_body(
            &registry,
            action,
            ActionRouteKind::Invoke,
            &serde_json::to_vec(&invalid).unwrap()
        )
        .is_err());
    }

    for refused in [
        br#"{"input":{"case-ref":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#.as_slice(),
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":4},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#,
        br#"{"input":{"caseId":null,"newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":null},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\"","revision":1}}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"*"}}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}},"results":["renamed"]}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed","newLabel":"Duplicate"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#,
    ] {
        assert!(parse_body(&registry, action, ActionRouteKind::Invoke, refused).is_err());
    }
}

#[test]
fn only_an_invocation_that_takes_files_reads_past_the_snapshot_budget() {
    let registry = compiled();
    let mut action = registry.actions().actions[0].clone();
    let snapshot = action.maximum_snapshot_bytes as usize;
    for kind in [
        ActionRouteKind::Availability,
        ActionRouteKind::Invoke,
        ActionRouteKind::TargetConditions,
    ] {
        assert_eq!(maximum_action_body_bytes(&action, kind), snapshot);
    }
    action.attachments.insert(
        "evidence".to_owned(),
        crate::model::CompiledActionAttachment {
            effect_id: "rename".to_owned(),
            entity_id: "case".to_owned(),
            slot_id: "evidence".to_owned(),
            maximum_bytes: 3_000,
            content_types: vec!["text/plain".to_owned()],
        },
    );
    // Neither read takes a file, so neither reads more than the snapshot.
    assert_eq!(
        maximum_action_body_bytes(&action, ActionRouteKind::Availability),
        snapshot
    );
    assert_eq!(
        maximum_action_body_bytes(&action, ActionRouteKind::TargetConditions),
        snapshot
    );
    // The invocation adds the file in base64 with its member framing.
    assert!(maximum_action_body_bytes(&action, ActionRouteKind::Invoke) >= snapshot + 4_000);

    for (kind, mut body) in [
        (
            ActionRouteKind::Availability,
            json!({"input":{"caseId":"00000000-0000-4000-8000-000000000001"},
                "targetInput":"caseId"}),
        ),
        (
            ActionRouteKind::TargetConditions,
            json!({"input":{"caseId":"00000000-0000-4000-8000-000000000001"}}),
        ),
    ] {
        assert!(parse_body(
            &registry,
            &action,
            kind,
            &serde_json::to_vec(&body).unwrap()
        )
        .is_ok());
        body["attachments"] = json!({"evidence":{
            "contentType":"text/plain", "sha256":"0".repeat(64), "content":"ZmlsZQ=="}});
        assert!(parse_body(
            &registry,
            &action,
            kind,
            &serde_json::to_vec(&body).unwrap()
        )
        .is_err());
    }
}

#[test]
fn a_fixed_patch_target_declared_optional_is_refused_at_compile() {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    project.actions[0].inputs[0].required = false;
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("a fixed patch target must be required");
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "breg.action.effect-target-required"
            && diagnostic.path == "actions[rename-case].plan.effects[].target.fromInput"
            && diagnostic.message == "an Action patch target must refer to a required reference input; add `required: true` to input `case-ref`"
    }), "{failure:?}");
}

#[test]
fn invoke_and_target_conditions_require_a_non_null_fixed_patch_target() {
    let registry = compiled();
    let action = &registry.actions().actions[0];
    assert!(
        action
            .inputs
            .iter()
            .find(|input| input.id == "case-ref")
            .unwrap()
            .required
    );
    let complete = br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#;
    assert!(parse_body(&registry, action, ActionRouteKind::Invoke, complete).is_ok());
    for refused in [
        br#"{"input":{"newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#.as_slice(),
        br#"{"input":{"caseId":null,"newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#,
    ] {
        assert_eq!(
            parse_error_path(&registry, action, ActionRouteKind::Invoke, refused),
            "/input/caseId"
        );
    }
    for refused in [
        br#"{"input":{}}"#.as_slice(),
        br#"{"input":{"caseId":null}}"#,
    ] {
        assert_eq!(
            parse_error_path(
                &registry,
                action,
                ActionRouteKind::TargetConditions,
                refused
            ),
            "/input/caseId"
        );
    }
}

#[test]
fn invoke_with_every_optional_source_omitted_is_refused_at_the_first_input() {
    let project = parse_project_yaml(include_bytes!(
        "../../../tests/fixtures/fixed-optional-action-input.yaml"
    ))
    .unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let action = &registry.actions().actions[0];
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{}}"#
        ),
        "/input/displayLabel"
    );
}

fn optional_patch_registry() -> CompiledRegistry {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    let fields = &mut project.entities[0].fields;
    let action = &mut project.actions[0];
    fields[0].required = false;
    action.inputs[1].required = false;
    // The set map visits alias before label, but newLabel is declared first.
    for (id, api_name) in [("alias", "newAlias"), ("note", "newNote")] {
        let mut field = fields[0].clone();
        field.id = id.into();
        fields.push(field);
        let mut input = action.inputs[1].clone();
        input.id = id.into();
        input.api_name = Some(api_name.into());
        action.inputs.push(input);
    }
    let crate::contract::ActionPlanSource::Fixed { effects } = &mut action.plan else {
        panic!("expected a fixed plan")
    };
    effects[0].set = serde_json::from_value(json!({
        "alias":{"fromInput":"alias"},
        "label":{"fromInput":"case-label"},
        "note":{"fromInput":"note"}
    }))
    .unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

#[test]
fn invoke_patch_with_all_optional_sources_omitted_names_the_first_declared_input() {
    let registry = optional_patch_registry();
    let action = &registry.actions().actions[0];
    let body = br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"}}"#;
    assert_eq!(
        parse_error_path(&registry, action, ActionRouteKind::Invoke, body),
        "/input/newLabel"
    );
}

#[test]
fn target_conditions_and_availability_ignore_the_empty_write_rule() {
    let registry = optional_patch_registry();
    let action = &registry.actions().actions[0];
    let conditions = br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"}}"#;
    let availability =
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"},"targetInput":"caseId"}"#;
    parse_body(
        &registry,
        action,
        ActionRouteKind::TargetConditions,
        conditions,
    )
    .unwrap();
    parse_body(
        &registry,
        action,
        ActionRouteKind::Availability,
        availability,
    )
    .unwrap();
}

#[test]
fn fixed_optional_from_input_is_typed_and_rejects_null_at_http_admission() {
    let project = parse_project_yaml(include_bytes!(
        "../../../tests/fixtures/fixed-optional-action-input.yaml"
    ))
    .unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let action = &registry.actions().actions[0];
    assert!(action.handler.is_none());
    let complete = br#"{"input":{"displayLabel":"A label"}}"#;
    let null = br#"{"input":{"displayLabel":null}}"#;
    let schema = crate::artifacts::openapi_action_input_schema(action);
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    assert!(validator.is_valid(&serde_json::from_slice::<Value>(complete).unwrap()));
    assert!(!validator.is_valid(&serde_json::from_slice::<Value>(null).unwrap()));
    assert!(parse_body(&registry, action, ActionRouteKind::Invoke, complete).is_ok());
    assert_eq!(
        parse_error_path(&registry, action, ActionRouteKind::Invoke, null),
        "/input/displayLabel"
    );
}

#[test]
fn handler_timestamp_admission_enforces_the_kernel_string_bound_without_changing_fixed_inputs() {
    let mut project = parse_project_yaml(include_bytes!(
        "../../../tests/fixtures/fixed-optional-action-input.yaml"
    ))
    .unwrap();
    project.actions[0].inputs[0].field_type = crate::contract::FieldTypeSource::Timestamp;
    project.entities[0].fields[0].field_type = crate::contract::FieldTypeSource::Timestamp;
    let oversized = serde_json::to_vec(&json!({
        "input": {"displayLabel": format!("2026-09-08T10:20:30.{}Z", "1".repeat(16_384))}
    }))
    .unwrap();
    let fixed = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    assert!(parse_body(
        &fixed,
        &fixed.actions().actions[0],
        ActionRouteKind::Invoke,
        &oversized
    )
    .is_ok());

    project.functions.push(
        serde_json::from_value(json!({
            "id":"create-entry-plan", "runtime":"rhai", "source":"handlers/create-entry.rhai",
            "entrypoint":"plan", "abi":"registry.action-plan/v1"
        }))
        .unwrap(),
    );
    project.actions[0].plan = serde_json::from_value(json!({
        "type":"scripted", "actionPlan":"create-entry-plan", "inputs":["label"],
        "writes": [{"id": "created", "target": {"recordType": "entry"}, "operation": "create", "fields": ["label"]}]
    })).unwrap();
    let handler = crate::compiler::compile_project_with_assets(
        &project,
        &[],
        &[crate::contract::ModuleAssetSource {
            module: None,
            path: "handlers/create-entry.rhai".to_owned(),
            bytes: br#"fn plan(ctx) { #{effects:[#{id:"created",set:#{label:"2026-09-08T10:20:30Z"}}]} }"#.to_vec(),
        }],
        CompileProfile::Authoring,
    ).unwrap();
    let action = &handler.actions().actions[0];
    for accepted in [
        br#"{"input":{"displayLabel":"2026-09-08T10:20:30.123Z"}}"#.as_slice(),
        br#"{"input":{"displayLabel":null}}"#,
        br#"{"input":{}}"#,
    ] {
        assert!(parse_body(&handler, action, ActionRouteKind::Invoke, accepted).is_ok());
    }
    assert_eq!(
        parse_error_path(&handler, action, ActionRouteKind::Invoke, &oversized),
        "/input/displayLabel"
    );
}

#[test]
fn malformed_action_body_reports_only_safe_field_paths() {
    let registry = compiled();
    let action = &registry.actions().actions[0];

    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"}}"#
        ),
        "/input/newLabel"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":4},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#
        ),
        "/input/newLabel"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed","secret_claim":"north"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}}}"#
        ),
        "/input"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"}}"#
        ),
        "/preconditions"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"*"}}}"#
        ),
        "/preconditions/caseId/ifMatch"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\"","secret_claim":"north"}}}"#
        ),
        "/preconditions/caseId"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"secret_claim":"north"}}}"#
        ),
        "/preconditions/caseId"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"secret_claim":{"ifMatch":"\"opaque\""}}}"#
        ),
        "/preconditions"
    );
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"},"preconditions":{"caseId":{"ifMatch":"\"opaque\""}},"secret_claim":"north"}"#
        ),
        ""
    );
}

#[test]
fn field_paths_escape_declared_public_input_names() {
    assert_eq!(
        json_pointer(["input", "declared/name~with~tilde"]),
        "/input/declared~1name~0with~0tilde"
    );
}

#[tokio::test]
async fn correlated_action_problem_preserves_safe_field_path() {
    let response = invalid_action_request(ParseActionError::at("/input/newLabel"));
    let correlation = crate::correlation::RequestCorrelation::breg_created();
    let response =
        crate::correlation::finish_response(response, &correlation, "POST", Instant::now());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = parse_json_strict(&bytes).unwrap();
    assert_eq!(body["code"], "request.invalid");
    assert_eq!(body["fieldPath"], "/input/newLabel");
    assert_eq!(body["traceId"], correlation.trace_id().as_str());
}

#[test]
fn condition_read_accepts_only_exact_patch_role_identifiers() {
    let registry = compiled();
    let action = &registry.actions().actions[0];
    let parsed = parse_body(
        &registry,
        action,
        ActionRouteKind::TargetConditions,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"}}"#,
    )
    .unwrap();
    assert_eq!(parsed.input.len(), 1);
    assert!(parsed.preconditions.is_empty());
    for refused in [
        br#"{"input":{}}"#.as_slice(),
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001","newLabel":"Changed"}}"#,
        br#"{"input":{"caseId":"not-a-record"}}"#,
        br#"{"input":{"caseId":"00000000-0000-4000-8000-000000000001"},"preconditions":{}}"#,
        br#"{"input":{"caseId":["00000000-0000-4000-8000-000000000001"]}}"#,
    ] {
        assert!(parse_body(
            &registry,
            action,
            ActionRouteKind::TargetConditions,
            refused
        )
        .is_err());
    }
}

fn parse_error_path(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    kind: ActionRouteKind,
    body: &[u8],
) -> String {
    match parse_body(registry, action, kind, body) {
        Ok(_) => panic!("body is refused"),
        Err(error) => error.field_path,
    }
}

fn guardian_service_project(stated: bool) -> (Value, VerifiedRequestClaims) {
    let mut project = registry_platform_yaml::Reader::new("registry.yaml")
        .decode::<Value>(
            include_bytes!(
                "../../../../../products/breg/examples/guardian-for-child/registry.yaml"
            ),
            &registry_platform_yaml::Expect::one(&crate::contract::PROJECT_FORMAT),
        )
        .unwrap()
        .value;
    let mut proposed = project["actions"]["submit-enrolment"].clone();
    proposed["execution"] = json!({"mode":"proposal","proposal":{
        "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"}
    }});
    project["actions"]["propose-enrolment"] = proposed;
    let profile = &mut project["accessProfiles"]["guardian"];
    profile["actorKind"] = json!("service");
    profile["requesterClients"] = json!(["coordinator"]);
    let permissions = &mut profile["permissions"];
    let targets = permissions["actions"][0]["targets"].clone();
    permissions["actions"].as_array_mut().unwrap().push(json!({
        "action":"propose-enrolment","operations":["start"],"targets":targets
    }));
    permissions["proposals"] = json!([{
        "action":"propose-enrolment","operations":["get"],"party":"owner","targets":targets
    }]);
    if stated {
        for kind in ["records", "actions", "proposals"] {
            for grant in permissions[kind].as_array_mut().unwrap() {
                grant["actingFor"] = json!({"sourceLabel":"permits-procedure"});
            }
        }
    }
    let caller = claims("sub", ["registry:guardianship:act"], None, false)
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Service),
            Some("coordinator".to_owned()),
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
    (project, caller)
}

#[test]
fn party_list_excludes_statement_grants_from_ordinary_service_authority() {
    for stated in [false, true] {
        let (mut project, caller) = guardian_service_project(stated);
        // Give each admission path its own profile so a Record grant cannot mask the others.
        let guardian = project["accessProfiles"]["guardian"].take();
        let grants = &guardian["permissions"];
        let profiles = ["guardian", "invoke", "lifecycle", "start"];
        project["recordTypes"]["guardianship"]["membership"]["profiles"] = json!(profiles);
        for (id, permissions) in [
            ("guardian", json!({"records": grants["records"]})),
            ("invoke", json!({"actions": [grants["actions"][0]]})),
            ("start", json!({"actions": [grants["actions"][1]]})),
            ("lifecycle", json!({"proposals": grants["proposals"]})),
        ] {
            let mut profile = guardian.clone();
            profile["permissions"] = permissions;
            project["accessProfiles"][id] = profile;
        }
        let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
        let registry = compile_project(&source, &[], CompileProfile::Authoring).unwrap();
        let sources = acting_for::eligible_party_sources(&registry, &caller);
        if stated {
            assert!(sources.is_empty(), "{sources:?}");
        } else {
            assert_eq!(sources.len(), 1);
            assert_eq!(sources[0].source_record_type, "guardianship");
            assert_eq!(sources[0].admitted_profiles, profiles);
        }
    }
}

fn guardian_party_sources(project: &Value) -> Vec<crate::api::ActingForSourceQuery> {
    let caller = claims("sub", ["registry:guardianship:act"], None, false)
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Human),
            None,
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
    let source = parse_project_yaml(&serde_json::to_vec(project).unwrap()).unwrap();
    let registry = compile_project(&source, &[], CompileProfile::Authoring).unwrap();
    acting_for::eligible_party_sources(&registry, &caller)
}

fn guardian_project() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .decode::<Value>(
            include_bytes!(
                "../../../../../products/breg/examples/guardian-for-child/registry.yaml"
            ),
            &registry_platform_yaml::Expect::one(&crate::contract::PROJECT_FORMAT),
        )
        .unwrap()
        .value
}

#[test]
fn party_list_discloses_validity_only_under_a_field_grant() {
    let project = guardian_project();
    let disclosed = |project: &Value| {
        let sources = guardian_party_sources(project);
        assert_eq!(sources.len(), 1, "{sources:?}");
        assert_eq!(sources[0].source_record_type, "guardianship");
        (
            sources[0].discloses_valid_from,
            sources[0].discloses_valid_until,
        )
    };
    // The guardian holds no grant on the guardianship rows themselves.
    assert_eq!(disclosed(&project), (false, false));
    let read_own_rows = |fields: Value| {
        let mut project = project.clone();
        project["accessProfiles"]["guardian"]["permissions"]["records"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "recordType": "guardianship",
                "rowBoundaries": [{"field": "guardian-principal", "claim": "sub", "operator": "equals"}],
                "operations": ["get"],
                "readableFields": fields,
            }));
        project
    };
    assert_eq!(
        disclosed(&read_own_rows(json!(["person", "active"]))),
        (false, false)
    );
    assert_eq!(
        disclosed(&read_own_rows(json!(["person", "valid-from"]))),
        (true, false)
    );
    assert_eq!(
        disclosed(&read_own_rows(json!(["person", "valid-until"]))),
        (false, true)
    );
    assert_eq!(
        disclosed(&read_own_rows(json!([
            "person",
            "valid-from",
            "valid-until"
        ]))),
        (true, true)
    );
}

#[test]
fn party_list_names_only_sources_and_profiles_a_grant_uses() {
    let mut project = guardian_project();
    // `viewer` reaches the caller and is listed by the source, but no grant
    // of it is bounded by guardianship.
    project["accessProfiles"]["viewer"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["registry:guardianship:act"],
        "permissions": {"records": [{
            "recordType": "enrolment",
            "rowBoundaries": "unrestricted",
            "operations": ["get"],
            "readableFields": ["status"],
        }]},
    });
    project["recordTypes"]["guardianship"]["membership"]["profiles"] =
        json!(["guardian", "viewer"]);
    // `proxy` lists the guardian, whose grants use only guardianship.
    let mut proxy = project["recordTypes"]["guardianship"].clone();
    proxy["route"] = json!("proxies");
    proxy["membership"]["profiles"] = json!(["guardian", "viewer"]);
    project["recordTypes"]["proxy"] = proxy;
    let sources = guardian_party_sources(&project);
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(sources[0].source_record_type, "guardianship");
    assert_eq!(sources[0].admitted_profiles, ["guardian"]);

    // A Proposal or Action grant bounded by the source uses it too.
    let mut action_only = project.clone();
    let guardian = &mut action_only["accessProfiles"]["guardian"]["permissions"];
    guardian["records"] = json!([]);
    let sources = guardian_party_sources(&action_only);
    assert_eq!(sources.len(), 1, "{sources:?}");
    assert_eq!(sources[0].admitted_profiles, ["guardian"]);
}

#[test]
fn acting_for_grants_cannot_be_used_as_ordinary_service_grants() {
    use crate::{model::ProposalOperation, postgres::ProposalAuthorityOperation};
    for stated in [false, true] {
        let (project, caller) = guardian_service_project(stated);
        let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
        let registry = Arc::new(compile_project(&source, &[], CompileProfile::Authoring).unwrap());
        let service = service_for(registry.clone(), true);
        let record = &registry.entities()["person"].access_profiles["guardian"];
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| route.operation == Operation::Invoke)
            .unwrap();
        let proposal = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.execution.is_proposal())
            .unwrap();
        let proposal_check = |operation| {
            proposals::authorize_checked(
                &registry,
                proposal,
                &caller,
                Some("guardian"),
                operation,
                None,
                proposals::PartySelection::Any,
            )
            .err()
            .map(|error| match error {
                proposals::ProposalAdmissionError::Refused(check) => check,
                other => panic!("unexpected admission error: {other:?}"),
            })
        };
        let checks = [
            authorize_profile_claims(record, &caller)
                .err()
                .map(|refusal| refusal.check),
            authorize_action_checked(&service, route, &caller, &QueryOptions::default())
                .err()
                .map(|error| match error {
                    ActionAdmissionError::Refused(check) => check,
                    other => panic!("unexpected admission error: {other:?}"),
                }),
            proposal_check(ProposalAuthorityOperation::Start),
            proposal_check(ProposalAuthorityOperation::Lifecycle(
                ProposalOperation::Get,
            )),
        ];
        assert_eq!(checks, [stated.then_some(FailedCheck::AccessProfile); 4]);
    }
}

const ACTION_INVOKE: &str = "/v1/actions/submit-enrolment";
const TARGET_CONDITIONS: &str = "/v1/actions/submit-enrolment/target-conditions";
const PROPOSAL_START: &str = "/v1/actions/propose-enrolment/proposals";
const PROPOSAL_ID: &str = "00000000-0000-4000-8000-000000000001";
const PARTY_ID: &str = "00000000-0000-4000-8000-000000000002";
const STATED_ACTOR: &str = "person-2";
// The ordinary profile is also eligible only when the caller explicitly selects guardian.
const STATING_PROFILE_CASES: [(&str, &str); 2] = [
    ("coordinator", "?accessProfile=guardian"),
    ("other-client", ""),
];

fn guardian_proposal_router(stating_client: &str, ordinary_client: &str) -> Router {
    let (registry, caller) = guardian_registry(stating_client, ordinary_client, &get_only());
    router(Arc::new(service_for(registry, true))).layer(Extension(caller))
}

fn get_only() -> Value {
    json!({"operations":["get"]})
}

/// Each member of `proposal_grant` replaces that member of the stating profile's Proposal grant.
fn guardian_registry(
    stating_client: &str,
    ordinary_client: &str,
    proposal_grant: &Value,
) -> (Arc<CompiledRegistry>, VerifiedRequestClaims) {
    let (mut project, caller) = guardian_service_project(true);
    // A revision guard gives the immediate Action a target-conditions route.
    // Proposals freeze revisions at submission and have no such route.
    project["actions"]["submit-enrolment"]["commitGuards"] =
        json!({"targets":[{"input":"person","revision":"unchanged"}]});
    let (ordinary, _) = guardian_service_project(false);
    let profiles = &mut project["accessProfiles"];
    profiles["guardian"]["requesterClients"] = json!([stating_client]);
    let grant = &mut profiles["guardian"]["permissions"]["proposals"][0];
    for (key, value) in proposal_grant.as_object().unwrap() {
        grant[key] = value.clone();
    }
    profiles["ordinary"] = ordinary["accessProfiles"]["guardian"].clone();
    profiles["ordinary"]["requesterClients"] = json!([ordinary_client]);
    project["recordTypes"]["guardianship"]["membership"]["profiles"] =
        json!(["guardian", "ordinary"]);
    let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
    let registry = Arc::new(compile_project(&source, &[], CompileProfile::Authoring).unwrap());
    (registry, caller)
}

fn proposal_requests(query: &str) -> [axum::http::request::Builder; 2] {
    [
        axum::http::Request::post(format!("{PROPOSAL_START}{query}")),
        axum::http::Request::get(format!("/v1/proposals/{PROPOSAL_ID}{query}")),
    ]
}

async fn assert_guardian_admission(
    app: &Router,
    request: axum::http::request::Builder,
    expected_status: StatusCode,
    expected_code: &str,
) {
    let request = request.body(Body::empty()).unwrap();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let response = app.clone().oneshot(request).await.unwrap();
    assert!(!response.headers().contains_key(ACTING_FOR_HEADER));
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    let body = std::str::from_utf8(&bytes).unwrap();
    for value in [
        PROPOSAL_ID,
        PARTY_ID,
        STATED_ACTOR,
        "synthetic-registrar",
        "coordinator",
        "other-client",
        "guardian",
        "ordinary",
        "permits-procedure",
    ] {
        assert!(!body.contains(value));
    }
    let problem = parse_json_strict(&bytes).unwrap();
    assert_eq!(
        (status, problem["code"].as_str()),
        (expected_status, Some(expected_code)),
        "{method} {path}"
    );
}

#[tokio::test]
async fn stated_record_create_and_get_admit_the_selected_service_before_validation() {
    // Stop after profile and party binding, before either operation reaches storage.
    for (ordinary_client, query) in STATING_PROFILE_CASES {
        let app = guardian_proposal_router("coordinator", ordinary_client);
        let collection = "/v1/records/enrolments";
        let separator = if query.is_empty() { '?' } else { '&' };
        for (request, code) in [
            (
                axum::http::Request::post(format!("{collection}{query}")),
                "request.invalid",
            ),
            (
                axum::http::Request::get(format!(
                    "{collection}/{PROPOSAL_ID}{query}{separator}limit=1"
                )),
                "query.invalid",
            ),
        ] {
            assert_guardian_admission(
                &app,
                request
                    .header(ACTING_FOR_HEADER, PARTY_ID)
                    .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR),
                StatusCode::BAD_REQUEST,
                code,
            )
            .await;
        }
    }
}

#[test]
fn stated_record_claims_require_the_service_principal_scope_and_row_claims() {
    let (project, caller) = guardian_service_project(true);
    let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
    let registry = compile_project(&source, &[], CompileProfile::Authoring).unwrap();
    let grant = &registry.entities()["enrolment"].access_profiles["guardian"];
    let refusal = |profile| {
        check_record_profile_claims(profile, &caller)
            .unwrap_err()
            .check
    };
    let mut profile = grant.clone();
    profile.principal_claim = "other".into();
    assert_eq!(refusal(&profile), FailedCheck::TokenClaims);
    let mut profile = grant.clone();
    profile.required_scopes = ["other".to_owned()].into();
    assert_eq!(refusal(&profile), FailedCheck::Scope);
    let mut profile = grant.clone();
    profile.row_boundaries.push(RowBoundarySource::for_claim(
        "person".into(),
        "subject".into(),
        BoundaryOperator::Equals,
    ));
    assert_eq!(refusal(&profile), FailedCheck::RowBoundary);
    let mut profile = grant.clone();
    profile.requester_clients = Default::default();
    assert_eq!(refusal(&profile), FailedCheck::AccessProfile);
    let mut profile = grant.clone();
    profile.actor_kind = None;
    assert_eq!(refusal(&profile), FailedCheck::AccessProfile);
}

#[test]
fn stated_record_create_fits_its_reference_without_granting_a_linked_read() {
    let (project, caller) = guardian_service_project(true);
    let source = parse_project_yaml(&serde_json::to_vec(&project).unwrap()).unwrap();
    let registry = Arc::new(compile_project(&source, &[], CompileProfile::Authoring).unwrap());
    let service = service_for(registry.clone(), true);
    let route = |entity: &str, operation| {
        registry
            .routes()
            .routes
            .iter()
            .find(|route| route.entity_id == entity && route.operation == operation)
            .unwrap()
    };
    let options = QueryOptions::default();
    let mut headers = HeaderMap::new();
    headers.insert(ACTING_FOR_HEADER, PARTY_ID.parse().unwrap());
    headers.insert(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR.parse().unwrap());
    let create = route("enrolment", Operation::Create);
    let get = route("person", Operation::Get);
    let mut surface = select_record_route(&service, create, &caller, &options, &headers).unwrap();
    assert!(acting_for::bind_record_acting_for(&registry, &mut surface, &caller, &headers).is_ok());
    assert!(surface.context.principal() == caller.principal());
    assert!(surface.context.party_binding().unwrap().stated_actor() == Some(STATED_ACTOR));
    assert!(authorize_route_with_reason(&service, get, &caller, &options).is_err());
    assert!(authorize_direct_route_mode(&service, get, &caller, &options, false).is_err());
    let mut targets = surface.context.reference_contexts();
    assert!(targets
        .next()
        .is_some_and(|(target, context)| target == "person"
            && context.selected_profile() == "guardian"
            && context.principal() == caller.principal()));
    assert!(targets.next().is_none());
}

#[tokio::test]
async fn stated_record_create_refuses_an_ordinary_profile_or_an_unlisted_client() {
    for (client, profile, status, code) in [
        (
            "coordinator",
            "ordinary",
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        ),
        (
            "other-client",
            "guardian",
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
    ] {
        let app = guardian_proposal_router(client, "coordinator");
        let request =
            axum::http::Request::post(format!("/v1/records/enrolments?accessProfile={profile}"))
                .header(ACTING_FOR_HEADER, PARTY_ID)
                .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR);
        assert_guardian_admission(&app, request, status, code).await;
    }
}

#[tokio::test]
async fn action_invoke_requires_a_statement_on_an_explicit_or_sole_eligible_profile() {
    assert_statement_required("POST", ACTION_INVOKE).await;
}

#[tokio::test]
async fn target_conditions_require_a_statement_on_an_explicit_or_sole_eligible_profile() {
    assert_statement_required("POST", TARGET_CONDITIONS).await;
}

#[tokio::test]
async fn proposal_start_requires_a_statement_on_an_explicit_or_sole_eligible_profile() {
    assert_statement_required("POST", PROPOSAL_START).await;
}

#[tokio::test]
async fn proposal_get_requires_a_statement_on_an_explicit_or_sole_eligible_profile() {
    assert_statement_required("GET", &format!("/v1/proposals/{PROPOSAL_ID}")).await;
}

#[tokio::test]
async fn a_stating_profile_refuses_a_party_request_without_a_statement_on_every_grant() {
    // Record and Action routes come from the compiled grants of the stating profile.
    // The Proposal grant holds every lifecycle operation the example can compile on a
    // service profile. `message` is refused at compile for a service and so has no route.
    const LIFECYCLE: [&str; 10] = [
        "get",
        "list",
        "edit",
        "submit",
        "revise",
        "cancel",
        "apply",
        "rebase",
        "retry",
        "get-review-status",
    ];
    let grant = json!({"operations":LIFECYCLE,"readableInputs":["person","school-name"]});
    for (ordinary_client, query) in STATING_PROFILE_CASES {
        let (registry, app) = stating_profile_router(ordinary_client, &grant);
        assert_every_grant_without_statement(&registry, &app, query, &LIFECYCLE).await;
    }
}

async fn assert_every_grant_without_statement(
    registry: &CompiledRegistry,
    app: &Router,
    query: &str,
    lifecycle: &[&str],
) {
    let guardian = |profiles: &[String]| profiles.iter().any(|id| id == "guardian");
    let request = |method: HttpMethod, path: &str| {
        let method = serde_json::to_value(method).unwrap();
        let path = path
            .replace("{record_id}", PROPOSAL_ID)
            .replace("{revision}", "1");
        (method.as_str().unwrap().to_owned(), path)
    };
    let records = registry.routes().routes.iter();
    let mut requests: Vec<_> = records
        .filter(|route| guardian(&route.access_profiles))
        .map(|route| request(route.method, &route.path))
        .collect();
    let mut availability = Vec::new();
    for route in &registry.actions().routes {
        if guardian(&route.access_profiles) {
            if route.kind == ActionRouteKind::Availability {
                availability.push(request(route.method, &route.path));
            } else {
                requests.push(request(route.method, &route.path));
            }
        }
    }
    let proposal = format!("/v1/proposals/{PROPOSAL_ID}");
    for &operation in lifecycle {
        requests.push(match operation {
            "get-review-status" => ("GET".to_owned(), format!("{proposal}/review-status")),
            "list" => ("GET".to_owned(), "/v1/proposals".to_owned()),
            "get" => ("GET".to_owned(), proposal.clone()),
            transition => ("POST".to_owned(), format!("{proposal}/{transition}")),
        });
    }
    // Eight Record routes, three Action routes and the ten Proposal operations.
    assert_eq!(requests.len(), 21, "{requests:#?}");
    for (method, path) in &requests {
        assert_statement_required_on(app, query, method, path).await;
    }
    // Availability selects only profiles without actingFor, so a stating grant
    // never admits it, with or without a statement.
    assert_eq!(availability.len(), 1);
    for (method, path) in &availability {
        let forbidden = (StatusCode::FORBIDDEN, "profile.not-authorized");
        assert_without_statement(app, query, method, path, forbidden).await;
    }
}

fn stating_profile_router(
    ordinary_client: &str,
    proposal_grant: &Value,
) -> (Arc<CompiledRegistry>, Router) {
    let (registry, caller) = guardian_registry("coordinator", ordinary_client, proposal_grant);
    // A revision reader mounts the revisions route. Admission refuses before it is read.
    let service = service_for(registry.clone(), true).with_revisions(Arc::new(UnreadRevisions));
    let app = router(Arc::new(service)).layer(Extension(caller));
    (registry, app)
}

async fn assert_statement_required(method: &str, path: &str) {
    let grant = get_only();
    for (ordinary_client, query) in STATING_PROFILE_CASES {
        let (_, app) = stating_profile_router(ordinary_client, &grant);
        assert_statement_required_on(&app, query, method, path).await;
    }
}

async fn assert_statement_required_on(app: &Router, query: &str, method: &str, path: &str) {
    let required = (
        StatusCode::BAD_REQUEST,
        "request.acting-for-statement-required",
    );
    assert_without_statement(app, query, method, path, required).await;
}

async fn assert_without_statement(
    app: &Router,
    query: &str,
    method: &str,
    path: &str,
    (status, code): (StatusCode, &str),
) {
    for party in [None, Some(PARTY_ID)] {
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(format!("{path}{query}"));
        if let Some(party) = party {
            request = request.header(ACTING_FOR_HEADER, party);
        }
        assert_guardian_admission(app, request, status, code).await;
    }
}

#[tokio::test]
async fn stated_action_invoke_reaches_payload_validation() {
    assert_stated_action_reaches_payload_validation(ACTION_INVOKE).await;
}

#[tokio::test]
async fn stated_target_conditions_reach_payload_validation() {
    assert_stated_action_reaches_payload_validation(TARGET_CONDITIONS).await;
}

#[tokio::test]
async fn stated_proposal_start_reaches_payload_validation() {
    assert_stated_action_reaches_payload_validation(PROPOSAL_START).await;
}

async fn assert_stated_action_reaches_payload_validation(path: &str) {
    // An empty JSON body fails parsing after admission and before storage.
    for (ordinary_client, query) in STATING_PROFILE_CASES {
        let app = guardian_proposal_router("coordinator", ordinary_client);
        let mut request = axum::http::Request::post(format!("{path}{query}"))
            .header(ACTING_FOR_HEADER, PARTY_ID)
            .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR)
            .header(CONTENT_TYPE, "application/json");
        if path != TARGET_CONDITIONS {
            request = request.header("idempotency-key", "admission-test");
        }
        assert_guardian_admission(&app, request, StatusCode::BAD_REQUEST, "request.invalid").await;
    }
}

#[tokio::test]
async fn action_ordinary_profile_refuses_a_statement_without_fallback() {
    let app = guardian_proposal_router("coordinator", "coordinator");
    for path in [ACTION_INVOKE, TARGET_CONDITIONS] {
        let request = axum::http::Request::post(format!("{path}?accessProfile=ordinary"))
            .header(ACTING_FOR_HEADER, PARTY_ID)
            .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR);
        assert_guardian_admission(
            &app,
            request,
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        )
        .await;
    }
}

#[tokio::test]
async fn unlisted_client_cannot_select_the_stating_action_profile() {
    let app = guardian_proposal_router("other-client", "coordinator");
    for path in [ACTION_INVOKE, TARGET_CONDITIONS, PROPOSAL_START] {
        let request = || axum::http::Request::post(format!("{path}?accessProfile=guardian"));
        let party = || request().header(ACTING_FOR_HEADER, PARTY_ID);
        for request in [
            request(),
            party(),
            party().header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR),
        ] {
            assert_guardian_admission(
                &app,
                request,
                StatusCode::FORBIDDEN,
                "profile.not-authorized",
            )
            .await;
        }
    }
}

#[tokio::test]
async fn proposal_start_admits_a_complete_statement_before_body_validation() {
    // Omit Content-Type to stop after admission and before any database work.
    for (ordinary_client, query) in STATING_PROFILE_CASES {
        let app = guardian_proposal_router("coordinator", ordinary_client);
        let request = axum::http::Request::post(format!("{PROPOSAL_START}{query}"))
            .header(ACTING_FOR_HEADER, PARTY_ID)
            .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR);
        assert_guardian_admission(
            &app,
            request,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported.media-type",
        )
        .await;
    }
}

#[tokio::test]
async fn proposal_ordinary_profile_refuses_a_statement_without_fallback() {
    let app = guardian_proposal_router("coordinator", "coordinator");
    for request in proposal_requests("?accessProfile=ordinary") {
        assert_guardian_admission(
            &app,
            request
                .header(ACTING_FOR_HEADER, PARTY_ID)
                .header(ACTING_FOR_ACTOR_HEADER, STATED_ACTOR),
            StatusCode::BAD_REQUEST,
            "request.acting-for-statement-not-accepted",
        )
        .await;
    }
}

#[tokio::test]
async fn proposal_missing_statement_does_not_reveal_a_grant_to_an_ineligible_client() {
    let app = guardian_proposal_router("other-client", "coordinator");
    for party in [None, Some(PARTY_ID)] {
        for mut request in proposal_requests("?accessProfile=guardian") {
            if let Some(party) = party {
                request = request.header(ACTING_FOR_HEADER, party);
            }
            assert_guardian_admission(
                &app,
                request,
                StatusCode::FORBIDDEN,
                "profile.not-authorized",
            )
            .await;
        }
    }
}

#[test]
fn action_authority_has_no_crud_requirement_or_profile_fallback() {
    let registry = compiled();
    assert!(registry.routes().routes.is_empty());
    let service = service_for(registry.clone(), true);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let authorized_claims = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    let surface = authorize_action(
        &service,
        route,
        &authorized_claims,
        &QueryOptions::default(),
    )
    .unwrap();
    assert_eq!(surface.context.selected_profile(), "registrar");
    assert_eq!(
        surface.context.result_effects(),
        &BTreeSet::from(["renamed".to_owned()])
    );
    assert_eq!(
        surface.context.target_authority()["case"][0].field(),
        "region"
    );
    let supervisor = claims(
        "registry_principal",
        ["case.supervise"],
        Some("case-management"),
        false,
    );
    assert_eq!(
        authorize_action(&service, route, &supervisor, &QueryOptions::default())
            .expect("selection by fit chooses the sole admitting supervisor profile")
            .context
            .selected_profile(),
        "supervisor"
    );
    let registrar = QueryOptions::parse(Some("accessProfile=registrar"), false).unwrap();
    assert!(authorize_action(&service, route, &supervisor, &registrar).is_none());
    let explicit = QueryOptions::parse(Some("accessProfile=supervisor"), false).unwrap();
    assert!(authorize_action(&service, route, &supervisor, &explicit)
        .unwrap()
        .context
        .result_effects()
        .is_empty());
    for denied in [
        claims("sub", ["case.rename"], Some("case-management"), true),
        claims("registry_principal", ["case.rename"], None, true),
        claims(
            "registry_principal",
            ["case.rename"],
            Some("other-purpose"),
            true,
        ),
        claims(
            "registry_principal",
            ["case.rename"],
            Some("case-management"),
            false,
        ),
    ] {
        assert!(authorize_action(&service, route, &denied, &QueryOptions::default()).is_none());
    }
    let mut forged = route.clone();
    forged.path.push_str("/forged");
    assert!(authorize_action(
        &service,
        &forged,
        &authorized_claims,
        &QueryOptions::default()
    )
    .is_none());
    assert!(visible_actions(
        &service_for(registry, false),
        &authorized_claims,
        &QueryOptions::default()
    )
    .is_empty());
}

#[tokio::test]
async fn human_identity_is_the_principal_claim_and_a_human_token_without_it_is_refused() {
    let registry = compiled();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.to_owned()]);
    verifier.allowed_clients = vec!["agent-client".to_owned()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".to_owned())),
    )
    .expect("human verifier config is valid");
    let claims = json!({
        "aud": audience,
        "azp": "agent-client",
        "registry_principal": "reviewer-principal",
        "registry_actor_kind": "human",
        "registry_purpose": "case-management",
        "regions": ["north"],
        "scope": "case.rename"
    });

    // The person is named by the principal claim, with no `sub` needed.
    let named = auth
        .authenticate(&idp.mint_token(claims.clone()))
        .await
        .expect("a human token with its principal claim authenticates");
    let identity = named
        .human_identity()
        .expect("a human token names a person");
    assert_eq!(identity.issuer, idp.issuer());
    assert_eq!(identity.subject, "reviewer-principal");

    // A human token without the principal claim is refused before it can
    // name anyone, even when it carries `sub`.
    let mut unnamed = claims;
    unnamed
        .as_object_mut()
        .unwrap()
        .remove("registry_principal");
    unnamed["sub"] = json!("reviewer-principal");
    assert!(matches!(
        auth.authenticate(&idp.mint_token(unnamed)).await,
        Err(crate::auth::AuthenticationError::InvalidClaims)
    ));
}

/// A delegated actor without an explicit task grant cannot invoke an Action,
/// including through a profile declaring no `actorKind` or a human kind.
#[tokio::test]
async fn delegated_token_is_refused_at_immediate_action_admission() {
    let registry = compiled();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let actor = "00000000-0000-4000-8000-0000000000aa";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.to_owned()]);
    verifier.allowed_clients = vec!["agent-client".to_owned()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".to_owned()))
            .with_trusted_actors(BTreeMap::from([(
                "agent-client".to_owned(),
                actor.to_owned(),
            )])),
    )
    .expect("delegated verifier config is valid");
    let service = service_for(registry.clone(), true);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    // `registrar` declares no actorKind and admits every kind of direct token.
    let registrar = QueryOptions::parse(Some("accessProfile=registrar"), false).unwrap();
    // `client-human` binds the same client to a human actor.
    let client_human = QueryOptions::parse(Some("accessProfile=client-human"), false).unwrap();
    // A token exchange copies the citizen's kind claim from the subject token.
    let claims = json!({
        "aud": audience,
        "sub": "citizen-sub",
        "azp": "agent-client",
        "registry_principal": "citizen-sub",
        "registry_actor_kind": "human",
        "registry_purpose": "case-management",
        "regions": ["north"],
        "scope": "case.rename"
    });
    let direct = auth
        .authenticate(&idp.mint_token(claims.clone()))
        .await
        .expect("token without act authenticates");
    assert!(authorize_action(&service, route, &direct, &registrar).is_some());
    assert!(authorize_action(&service, route, &direct, &client_human).is_some());

    for act in [
        json!({"sub": actor}),
        json!({"sub": actor, "iss": idp.issuer()}),
    ] {
        let mut delegated_claims = claims.clone();
        delegated_claims["act"] = act;
        let delegated = auth
            .authenticate(&idp.mint_token(delegated_claims))
            .await
            .expect("registered client and actor pair authenticates");
        assert!(authorize_action(&service, route, &delegated, &registrar).is_none());
        assert!(authorize_action(&service, route, &delegated, &client_human).is_none());
    }
}

#[tokio::test]
async fn action_only_discovery_is_profile_filtered_without_entity_read_access() {
    let registry = compiled();
    let action = &registry.actions().actions[0];
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|r| r.kind == ActionRouteKind::Invoke)
        .unwrap();
    // Generated project bytes predate live settlement. Upgrading the engine
    // must not change the pinned registry for the same project.
    let packaged = crate::artifacts::openapi_action_operation(
        route,
        action,
        registry.entities(),
        crate::artifacts::OpenApiAccessProfiles::All,
    );
    assert!(!packaged.to_string().contains("settleReceipt"));
    let service = Arc::new(service_for(registry, true));
    let registrar = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    let supervisor = claims(
        "registry_principal",
        ["case.supervise"],
        Some("case-management"),
        false,
    );

    let response = super::super::registry_metadata(
        State(service.clone()),
        Authenticated(registrar.clone()),
        RawQuery(None),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["registry-action-settlement"],
        "by-key-v1"
    );
    let body = response_json(response).await;
    assert_matches_emitted_registry_metadata_schema(&service, registrar, None, &body).await;
    assert_eq!(body["recordTypes"], json!([]));
    assert_eq!(body["actions"][0]["id"], "rename-case");
    assert_eq!(
        body["actions"][0]["requiredConditionKeys"],
        json!(["caseId"])
    );
    assert!(!body.to_string().contains("registry_principal"));
    assert!(!body.to_string().contains("rowBoundaries"));

    let response = super::super::openapi(
        State(service.clone()),
        Authenticated(supervisor.clone()),
        RawQuery(Some("accessProfile=supervisor".to_owned())),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    let operation = &body["paths"]["/v1/actions/rename-case"]["post"];
    assert!(
        operation["requestBody"]["content"]["application/json"]["schema"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["required"] == json!(["settleReceipt"]))
    );
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["oneOf"][1]
            ["properties"]["settlement"]["const"],
        "prevented"
    );
    assert_eq!(
        body["paths"]["/v1/registry"]["get"]["responses"]["200"]["headers"]
            ["Registry-Action-Settlement"]["schema"]["const"],
        "by-key-v1"
    );
    assert!(body["paths"]["/v1/actions/rename-case/target-conditions"]["post"].is_object());
    assert!(body["paths"]["/v1/registry"]["get"].is_object());
    for gis_path in [
        "/v1/gis",
        "/v1/gis/api",
        "/v1/gis/conformance",
        "/v1/gis/collections",
    ] {
        assert!(
            body["paths"][gis_path]["get"].is_object(),
            "action-only OpenAPI includes unconditional GIS metadata route {gis_path}"
        );
    }
    assert!(body["paths"]
        .get("/v1/gis/collections/{collection}")
        .is_none());
    assert!(body["paths"]
        .get("/v1/gis/collections/{collection}/items")
        .is_none());
    assert!(body["paths"].get("/v1/schemas/{record_type_id}").is_none());
    assert!(body["paths"]
        .as_object()
        .unwrap()
        .keys()
        .all(|path| path.starts_with("/v1/actions/")
            || matches!(
                path.as_str(),
                "/health"
                    | "/ready"
                    | "/openapi.json"
                    | "/v1/registry"
                    | "/v1/gis"
                    | "/v1/gis/api"
                    | "/v1/gis/conformance"
                    | "/v1/gis/collections"
            )));
    let supervisor_metadata = response_json(
        super::super::registry_metadata(
            State(service.clone()),
            Authenticated(supervisor.clone()),
            RawQuery(Some("accessProfile=supervisor".to_owned())),
        )
        .await,
    )
    .await;
    assert_matches_emitted_registry_metadata_schema(
        &service,
        supervisor,
        Some("accessProfile=supervisor"),
        &supervisor_metadata,
    )
    .await;
    let result_schema = crate::artifacts::openapi_action_response_schema_id("rename-case");
    assert_eq!(
        body["components"]["schemas"][&result_schema]["properties"]["results"]["properties"],
        json!({})
    );
    assert!(!body.to_string().contains("registrar"));

    // A caller whose token matches no profile has no visible operation or
    // action and receives the same value-free 404 as on record routes.
    let unmatched = claims("sub", ["case.rename"], Some("case-management"), true);
    let hidden = super::super::registry_metadata(
        State(service.clone()),
        Authenticated(unmatched.clone()),
        RawQuery(None),
    )
    .await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    let refused = super::super::openapi(
        State(service),
        Authenticated(unmatched),
        RawQuery(Some("accessProfile=supervisor".to_owned())),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
}

/// A client compares what it saved with this list before it sends a prepared
/// call, so it covers the profile that call uses and no other.
#[tokio::test]
async fn metadata_lists_the_earlier_revisions_of_the_selected_profile() {
    let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
    let (first, second, action) = (revision("1"), revision("2"), revision("a"));
    let listed = PublishedContinuations::for_test(
        "rename-case",
        "registrar",
        &[
            (second.as_str(), action.as_str()),
            (first.as_str(), action.as_str()),
        ],
    );
    let service = Arc::new(service_over(compiled(), |mutations| {
        Some(mutations.with_action_continuations(listed))
    }));
    let registrar = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    let supervisor = claims(
        "registry_principal",
        ["case.supervise"],
        Some("case-management"),
        false,
    );
    for (caller, profile, expected) in [
        (
            registrar,
            "registrar",
            Some(json!([
                {"registryRevision": second, "revision": action},
                {"registryRevision": first, "revision": action},
            ])),
        ),
        (supervisor, "supervisor", None),
    ] {
        let query = format!("accessProfile={profile}");
        let body = response_json(
            super::super::registry_metadata(
                State(service.clone()),
                Authenticated(caller.clone()),
                RawQuery(Some(query.clone())),
            )
            .await,
        )
        .await;
        assert_eq!(body["actions"][0]["access"]["selectedProfile"], profile);
        assert_eq!(
            body["actions"][0].get("continuesFrom"),
            expected.as_ref(),
            "{profile}"
        );
        assert_matches_emitted_registry_metadata_schema(&service, caller, Some(&query), &body)
            .await;
    }
}

/// Without its list a caller would hold a call that may go on, so an unread
/// list is an outage and not an empty one.
#[tokio::test]
async fn metadata_is_unavailable_while_the_earlier_revisions_cannot_be_read() {
    let service = Arc::new(service_over(compiled(), Some));
    let registrar = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    let response =
        super::super::registry_metadata(State(service), Authenticated(registrar), RawQuery(None))
            .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn guardian_metadata(app: Router) -> Value {
    let request = axum::http::Request::get("/v1/registry")
        .body(Body::empty())
        .unwrap();
    response_json(app.oneshot(request).await.unwrap()).await
}

fn guardian_action<'a>(document: &'a Value, profile: &str, id: &str) -> &'a Value {
    let action = document["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|action| action["id"] == id)
        .unwrap_or_else(|| panic!("missing {id} for {profile}"));
    assert_eq!(action["access"]["selectedProfile"], profile);
    assert_eq!(action["accessProfiles"], json!([profile]));
    action
}

fn assert_guardian_invoke(document: &Value, profile: &str) {
    let action = guardian_action(document, profile, "submit-enrolment");
    assert_eq!(action["execution"]["mode"], "immediate");
    let route = &action["routes"]["invoke"];
    assert_eq!(route["method"], "POST");
    assert_eq!(route["path"], "/v1/actions/submit-enrolment");
    assert_eq!(route["operationId"], "actions.submit-enrolment.invoke");
}

fn assert_guardian_start(document: &Value, profile: &str) {
    let action = guardian_action(document, profile, "propose-enrolment");
    assert_eq!(action["execution"]["mode"], "proposal");
    let route = &action["routes"]["start"];
    assert_eq!(route["method"], "POST");
    assert_eq!(route["path"], PROPOSAL_START);
    assert_eq!(route["operationId"], "actions.propose-enrolment.start");
}

fn assert_guardian_proposal_get(document: &Value, profile: &str) {
    let proposals = &document["proposals"];
    assert_eq!(proposals["get"]["accessProfiles"], json!([profile]));
    assert_eq!(proposals["accessProfiles"], json!([]));
    let entries = proposals["actions"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["actionId"], "propose-enrolment");
    assert_eq!(entries[0]["accessProfile"], profile);
    assert_eq!(entries[0]["operations"], json!(["get"]));
    assert_eq!(entries[0]["party"], "owner");
}

#[tokio::test]
async fn metadata_lists_a_statement_grant_to_its_client_without_a_statement() {
    let document = guardian_metadata(guardian_proposal_router("coordinator", "other-client")).await;
    assert_guardian_invoke(&document, "guardian");
}

#[tokio::test]
async fn metadata_lists_proposal_start_to_the_stating_client_without_a_statement() {
    let document = guardian_metadata(guardian_proposal_router("coordinator", "other-client")).await;
    assert_guardian_start(&document, "guardian");
}

#[tokio::test]
async fn metadata_lists_only_owner_get_to_the_stating_client_without_a_statement() {
    let document = guardian_metadata(guardian_proposal_router("coordinator", "other-client")).await;
    assert_guardian_proposal_get(&document, "guardian");
}

#[tokio::test]
async fn metadata_conceals_the_stating_profile_from_an_unlisted_client() {
    let app = guardian_proposal_router("other-client", "coordinator");
    assert_guardian_admission(
        &app,
        axum::http::Request::get("/v1/registry?accessProfile=guardian"),
        StatusCode::NOT_FOUND,
        "resource.not-found",
    )
    .await;
}

#[tokio::test]
async fn metadata_fits_only_the_ordinary_grants_for_an_unlisted_client() {
    let document = guardian_metadata(guardian_proposal_router("other-client", "coordinator")).await;
    assert_guardian_invoke(&document, "ordinary");
    assert_guardian_start(&document, "ordinary");
    assert_guardian_proposal_get(&document, "ordinary");
}

#[tokio::test]
async fn proposal_metadata_roundtrips_exact_profile_inventory_and_document_requirements() {
    use registry_breg_client::BRegMetadata;
    use tower::ServiceExt;

    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    project.actions[0].execution = serde_json::from_value(json!({
        "mode":"proposal", "proposal": {
            "review":{"type":"none"}, "application":{"mode":"manual"}, "retention":{"mode":"retain"},
            "attachments":[
                {"id":"supporting-file","required":true,"maximumBytes":1024,"contentTypes":["application/pdf"],"classification":"restricted"},
                {"id":"private-file","required":false,"maximumBytes":2048,"contentTypes":["image/png"],"classification":"restricted"}
            ]
        }
    })).unwrap();
    let mut hidden = project.actions[0].clone();
    hidden.id = "hidden-rename".into();
    project.actions.push(hidden);
    project.access_profiles.clear();
    for (profile, starts, operations, readable, slots) in [
        (
            "author",
            true,
            json!(["get"]),
            json!(["case-ref"]),
            json!(["supporting-file"]),
        ),
        ("starter", true, json!([]), json!([]), json!([])),
        (
            "reader",
            false,
            json!(["get"]),
            json!(["case-ref"]),
            json!(["supporting-file"]),
        ),
        ("queue", false, json!(["list"]), json!([]), json!([])),
        ("executor", false, json!(["apply"]), json!([]), json!([])),
        ("hidden", true, json!(["get"]), json!([]), json!([])),
    ] {
        let action = if profile == "hidden" {
            "hidden-rename"
        } else {
            "rename-case"
        };
        let targets = json!([{"recordType":"case","rowBoundaries":"unrestricted"}]);
        let actions = if starts {
            json!([{"action":action,"operations":["start"],"targets":targets}])
        } else {
            json!([])
        };
        let proposals = if operations.as_array().unwrap().is_empty() {
            json!([])
        } else {
            json!([{"action":action,"operations":operations,"party":"owner","targets":targets,
                "readableInputs":readable,"readableAttachments":slots}])
        };
        project.access_profiles.push(serde_json::from_value(json!({
            "id":profile,"principalClaim":"registry_principal",
            "requiredScopes":[if profile == "hidden" { "case.hidden" } else { "case.rename" }],
            "requiredPurposes":["case-management"], "permissions":{"actions":actions,"proposals":proposals}
        })).unwrap());
    }
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let service = Arc::new(service_for(registry, true));
    let caller = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    for profile in ["author", "starter", "reader", "queue", "executor"] {
        let mut request = axum::http::Request::builder()
            .uri(format!("/v1/registry?accessProfile={profile}"))
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(caller.clone());
        let response = super::super::router(service.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{profile}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let document = response_json(response).await;
        assert_matches_emitted_registry_metadata_schema(
            &service,
            caller.clone(),
            Some(&format!("accessProfile={profile}")),
            &document,
        )
        .await;
        assert_eq!(document["metadataVersion"], "2");
        let rendered = document.to_string();
        for hidden in [
            "hidden-rename",
            "case.hidden",
            "rowBoundaries",
            "reviewPolicy",
            "registry_principal",
        ] {
            assert!(!rendered.contains(hidden), "{profile} leaked {hidden}");
        }
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&document).unwrap()).unwrap();
        if profile == "starter" {
            assert!(metadata.proposal_actions().is_empty());
            assert!(document.get("proposals").is_none());
        } else {
            let inventory = metadata.proposal_actions();
            assert_eq!(inventory.len(), 1);
            assert_eq!(inventory[0].access_profile(), profile);
            assert_eq!(inventory[0].action_identifier(), "rename-case");
            assert_eq!(
                inventory[0].operations(),
                [match profile {
                    "queue" => "list",
                    "executor" => "apply",
                    _ => "get",
                }]
            );
            assert_eq!(
                inventory[0].readable_inputs(),
                if matches!(profile, "author" | "reader") {
                    vec!["case-ref"]
                } else {
                    vec![]
                }
            );
        }
        if matches!(profile, "queue" | "executor") {
            assert!(metadata.actions().is_empty());
            assert!(document.get("actions").is_none());
        } else {
            let action = &metadata.actions()[0];
            assert_eq!(action.access_profile(), profile);
            if profile == "reader" {
                assert_eq!(action.inputs().len(), 1);
                assert_eq!(action.inputs()[0].identifier(), "case-ref");
                assert_eq!(action.attachments().len(), 1);
                assert!(action.invoke_path().is_none());
                assert!(!rendered.contains("private-file"));
                assert!(action.submission_schema().is_none());
            } else {
                assert_eq!(action.inputs().len(), 2);
                assert_eq!(action.attachments().len(), 2);
                assert!(action.invoke_path().is_some());
                assert!(action.submission_schema().is_some());
            }
            let slot = action
                .attachments()
                .iter()
                .find(|slot| slot.identifier() == "supporting-file")
                .unwrap();
            assert!(slot.required());
            assert_eq!(slot.maximum_bytes(), 1024);
            assert_eq!(slot.content_types(), ["application/pdf"]);
        }
    }
    let mut request = axum::http::Request::builder()
        .uri("/v1/registry?accessProfile=hidden")
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(caller);
    assert_eq!(
        super::super::router(service)
            .oneshot(request)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

/// Each party entry is its own inventory entry, every entry names the inputs
/// it may write (#2720), and a reader's Action description keeps the effects
/// on Record types it can see (#2719).
#[tokio::test]
async fn proposal_metadata_serves_party_entries_writable_inputs_and_reader_effects() {
    use registry_breg_client::BRegMetadata;
    use tower::ServiceExt;

    let source = json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"party-metadata","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://party-metadata.example.test"},
        "datasets":{"licences": {}},
        "recordTypes":{
            "licence": {"route":"licences","primaryDataset":"licences","mutationMode":"mutable","classification":"internal",
                "fields":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}]},
            "ledger": {"route":"ledger","primaryDataset":"licences","mutationMode":"mutable","classification":"internal",
                "fields":[{"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"}]}},
        "actions":{
            "apply-for-licence": {"execution":{"mode":"proposal","proposal":{
                    "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"},
                    "subject":{"input":"holder"}}},
                "inputs":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[
                    {"id":"issued","target":{"recordType":"licence"},"operation":"create",
                        "set":{"holder":{"fromInput":"holder"},"statement":{"fromInput":"statement"}}},
                    {"id":"logged","target":{"recordType":"ledger"},"operation":"create",
                        "set":{"holder":{"fromInput":"holder"}}}]}}},
        "accessProfiles":{
            "citizen": {"principalClaim":"registry_principal","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{
                    "actions":[{"action":"apply-for-licence","operations":["start"],"targets":[
                        {"recordType":"licence","rowBoundaries":"unrestricted"},{"recordType":"ledger","rowBoundaries":"unrestricted"}]}],
                    "proposals":[
                        {"action":"apply-for-licence","party":"owner","operations":["get","list","edit","submit","cancel"],
                            "readableInputs":["holder","statement"],"writableInputs":["statement"],"targets":[
                            {"recordType":"licence","rowBoundaries":"unrestricted"},{"recordType":"ledger","rowBoundaries":"unrestricted"}]},
                        {"action":"apply-for-licence","party":"subject","operations":["get","list","cancel"],
                            "readableInputs":["holder"],"targets":[
                            {"recordType":"licence","rowBoundaries":"unrestricted"},{"recordType":"ledger","rowBoundaries":"unrestricted"}]}]}},
            "desk": {"principalClaim":"registry_principal","requiredScopes":["licence:desk"],"actorKind":"human",
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","operations":["get","list","edit","submit"],
                        "submitsFor":"anyone","readableInputs":["holder","statement"],"targets":[
                        {"recordType":"licence","rowBoundaries":"unrestricted"},{"recordType":"ledger","rowBoundaries":"unrestricted"}]}]}},
            "reader": {"principalClaim":"registry_principal","requiredScopes":["licence:read"],"actorKind":"human",
                "permissions":{
                    "records":[{"recordType":"licence","operations":["get"],"readableFields":["holder"],"rowBoundaries":"unrestricted"}],
                    "proposals":[{"action":"apply-for-licence","operations":["get"],"readableInputs":["holder"],"targets":[
                        {"recordType":"licence","rowBoundaries":"unrestricted"},{"recordType":"ledger","rowBoundaries":"unrestricted"}]}]}}}
    });
    let project = crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect("party metadata project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("party metadata compiles"),
    );
    let service = Arc::new(service_for(registry, true));
    let document = |scope: &'static str, profile: &'static str| {
        let service = service.clone();
        async move {
            let caller = VerifiedRequestClaims::authenticated_with_actor_kind(
                "registry_principal",
                "person-canary",
                BTreeSet::from([scope.to_owned()]),
                None,
                BTreeMap::new(),
                registry_platform_oidc::ActorKind::Human,
            )
            .unwrap();
            let mut request = axum::http::Request::builder()
                .uri(format!("/v1/registry?accessProfile={profile}"))
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(caller.clone());
            let response = super::super::router(service.clone())
                .oneshot(request)
                .await
                .unwrap();
            let body = response_json(response).await;
            assert_matches_emitted_registry_metadata_schema(
                &service,
                caller,
                Some(&format!("accessProfile={profile}")),
                &body,
            )
            .await;
            body
        }
    };

    let citizen = document("licence:self", "citizen").await;
    let entries = citizen["proposals"]["actions"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{citizen}");
    let owner = entries
        .iter()
        .find(|entry| entry["party"] == "owner")
        .unwrap();
    let subject = entries
        .iter()
        .find(|entry| entry["party"] == "subject")
        .unwrap();
    assert_eq!(owner["readableInputs"], json!(["holder", "statement"]));
    assert_eq!(owner["writableInputs"], json!(["statement"]));
    assert_eq!(subject["readableInputs"], json!(["holder"]));
    assert_eq!(subject["writableInputs"], json!([]));
    let action = &citizen["actions"][0];
    assert_eq!(action["subject"], json!({"input":"holder"}));
    assert_eq!(action["writableInputs"], json!(["statement"]));
    let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&citizen).unwrap()).unwrap();
    let inventory = metadata.proposal_actions();
    assert_eq!(inventory.len(), 2);
    let parsed_subject = inventory
        .iter()
        .find(|entry| entry.party() == Some(registry_breg_client::BRegProposalPartyRole::Subject))
        .unwrap();
    assert_eq!(parsed_subject.writable_inputs(), Some(&[][..]));
    assert_eq!(metadata.actions()[0].subject_input(), Some("holder"));

    // A grant without the list writes every declared input.
    let desk = document("licence:desk", "desk").await;
    let entry = &desk["proposals"]["actions"][0];
    assert!(entry.get("party").is_none());
    assert_eq!(entry["writableInputs"], json!(["holder", "statement"]));

    // A reader writes nothing and keeps the effects on Record types it reads.
    let reader = document("licence:read", "reader").await;
    assert_eq!(
        reader["proposals"]["actions"][0]["writableInputs"],
        json!([])
    );
    let action = &reader["actions"][0];
    assert_eq!(action["routes"], json!({}));
    assert_eq!(action["subject"], json!({"input":"holder"}));
    assert_eq!(
        action["resultEffects"],
        json!([{"effect":"issued","recordType":"licence","operation":"create"}]),
        "{action}"
    );
    assert_eq!(action["writableInputs"], json!([]));
    let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&reader).unwrap()).unwrap();
    assert_eq!(metadata.actions()[0].inputs().len(), 1);
    assert_eq!(metadata.actions()[0].inputs()[0].identifier(), "holder");
    assert_eq!(metadata.actions()[0].subject_input(), Some("holder"));
}

#[tokio::test]
async fn emitted_registry_metadata_schema_validates_scripted_actions_messages_and_forms() {
    let source = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "metadata-options",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://metadata-options.example.test"
        },
        "datasets": {"items": {}},
        "reviewAuthorities": {
            "casework": {"protocol": "id.registrystack.org/protocols/review/v1"}
        },
        "recordTypes": {
            "item": {
                "route": "items",
                "primaryDataset": "items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "label", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "note", "type": "string", "maximumLength": 64, "required": false, "classification": "internal"}
                ]
            }
        },
        "actionPlans": {
            "create-item-plan": {
                "runtime": "rhai",
                "source": "scripts/create.rhai",
                "entrypoint": "plan",
                "abi": "registry.action-plan/v1"
            }
        },
        "actions": {
            "scripted-create": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {"id": "label", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "note", "type": "string", "maximumLength": 64, "required": false, "classification": "internal"}
                ],
                "plan": {
                    "type": "scripted",
                    "actionPlan": "create-item-plan",
                    "inputs": ["label", "note"],
                    "writes": [
                        {"id": "created", "target": {"recordType": "item"}, "operation": "create", "fields": ["label", "note"]}
                    ]
                }
            },
            "form-proposal": {
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": {
                            "type": "required",
                            "authority": "casework",
                            "source": "metadata-options",
                            "policy": {"id": "item-review"}
                        },
                        "reviewContext": {
                            "id": "item-review-context",
                            "fields": {
                                "requestedLabel": {"type": "input", "input": "label"}
                            }
                        },
                        "application": {"mode": "automatic"},
                        "retention": {"mode": "retain"},
                        "messages": {"maximumCount": 12},
                        "additionalForms": {
                            "extra-info": {
                                "maximumCount": 1,
                                "inputs": [
                                    {"id": "reason", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"}
                                ]
                            }
                        }
                    }
                },
                "inputs": [
                    {"id": "label", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"}
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [
                        {"id": "created", "target": {"recordType": "item"}, "operation": "create", "set": {"label": {"fromInput": "label"}}}
                    ]
                }
            }
        },
        "accessProfiles": {
            "operator": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["items:write"],
                "actorKind": "human",
                "permissions": {
                    "actions": [
                        {"action": "scripted-create", "operations": ["invoke"], "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}], "results": ["created"]},
                        {"action": "form-proposal", "operations": ["start"], "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]}
                    ],
                    "proposals": [
                        {
                            "action": "form-proposal",
                            "operations": ["get", "list", "message", "add", "get-review-context"],
                            "readableInputs": ["label"],
                            "readableContextFields": ["requestedLabel"],
                            "readableForms": ["extra-info"],
                            "writableForms": ["extra-info"],
                            "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
                        }
                    ]
                }
            }
        }
    });
    let project = crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect("metadata options project parses");
    let assets = [crate::contract::ModuleAssetSource {
        module: None,
        path: "scripts/create.rhai".to_owned(),
        bytes: br#"fn plan(ctx) { #{effects:[#{id:"created",set:#{label:ctx.input.label}}]} }"#
            .to_vec(),
    }];
    let registry = Arc::new(
        crate::compiler::compile_project_with_assets(
            &project,
            &[],
            &assets,
            CompileProfile::Authoring,
        )
        .expect("metadata options project compiles"),
    );
    let service = Arc::new(service_for(registry, true));
    let caller = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        "operator-1",
        BTreeSet::from(["items:write".to_owned()]),
        None,
        BTreeMap::new(),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap();
    let metadata = response_json(
        super::super::registry_metadata(
            State(service.clone()),
            Authenticated(caller.clone()),
            RawQuery(Some("accessProfile=operator".to_owned())),
        )
        .await,
    )
    .await;
    assert_matches_emitted_registry_metadata_schema(
        &service,
        caller,
        Some("accessProfile=operator"),
        &metadata,
    )
    .await;
    let actions = metadata["actions"].as_array().expect("actions array");
    let scripted = actions
        .iter()
        .find(|action| action["id"] == "scripted-create")
        .expect("scripted action");
    assert_eq!(scripted["inputMode"], "handler");
    assert!(scripted["maximumInputStringBytes"].as_u64().is_some());
    let proposal = actions
        .iter()
        .find(|action| action["id"] == "form-proposal")
        .expect("proposal action");
    assert_eq!(
        proposal["messages"],
        json!({"maximumCount": 12, "maximumTextBytes": 2000})
    );
    assert!(proposal["additionalForms"]["extra-info"]["inputs"].is_array());
}

async fn assert_matches_emitted_registry_metadata_schema(
    service: &Arc<HttpService>,
    caller: VerifiedRequestClaims,
    query: Option<&str>,
    metadata: &Value,
) {
    let openapi = response_json(
        super::super::openapi(
            State(service.clone()),
            Authenticated(caller),
            RawQuery(query.map(str::to_owned)),
        )
        .await,
    )
    .await;
    let schema = &openapi["paths"]["/v1/registry"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    let compiled = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/response",
            "$defs": {"response": schema},
            "components": openapi["components"].clone(),
        }))
        .expect("emitted RegistryMetadata schema compiles");
    if let Err(errors) = compiled.validate(metadata) {
        let messages = errors
            .map(|err| format!("{} at {}", err, err.instance_path))
            .collect::<Vec<_>>();
        panic!(
            "emitted GET /v1/registry metadata failed RegistryMetadata schema: {}\ndocument: {}",
            messages.join("; "),
            metadata
        );
    };
}

async fn response_json(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    parse_json_strict(&bytes).unwrap()
}

fn claims<const N: usize>(
    name: &str,
    scopes: [&str; N],
    purpose: Option<&str>,
    boundary: bool,
) -> VerifiedRequestClaims {
    let direct = if boundary {
        BTreeMap::from([(
            "regions".to_owned(),
            VerifiedClaimValue::direct_string_set(["north"]).unwrap(),
        )])
    } else {
        BTreeMap::new()
    };
    VerifiedRequestClaims::authenticated(
        name,
        "synthetic-registrar",
        scopes.into_iter().map(str::to_owned).collect(),
        purpose.map(str::to_owned),
        direct,
    )
    .unwrap()
}

/// The service of `registry`. With `mutations` it serves Actions that continue
/// from no earlier revision.
fn service_for(registry: Arc<CompiledRegistry>, mutations: bool) -> HttpService {
    let continuations = PublishedContinuations::default();
    service_over(registry, |service| {
        mutations.then(|| service.with_action_continuations(continuations))
    })
}

/// The service of `registry` with the mutations `configure` returns, if any.
fn service_over(
    registry: Arc<CompiledRegistry>,
    configure: impl FnOnce(PostgresRecordMutationService) -> Option<PostgresRecordMutationService>,
) -> HttpService {
    let duration = Duration::from_secs(1);
    let service = HttpService::new(
        registry.clone(),
        ReadRuntimeIdentity {
            package_revision: "package-revision".to_owned(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
        },
        Arc::new(NoopRecords),
        Arc::new(Ready),
        Arc::new(CursorCodec::new(Zeroizing::new(vec![7; 32]), duration).unwrap()),
    );
    // Pool construction performs no database I/O. HTTP execution is tested by
    // the real PostgreSQL action journey; these tests exercise admission only.
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let pool = ConnectionConfig::require_tls_with_custom_ca(
        "postgresql://action_test@localhost/action-admission",
        certificate.cert.der(),
        PoolBounds::new(1, duration, duration, duration).unwrap(),
    )
    .unwrap()
    .build_pool()
    .unwrap();
    let mutations = configure(PostgresRecordMutationService::new(
        pool,
        registry,
        ExpectedRegistryIdentity {
            package_id: "test".to_owned(),
            database_id: "test".to_owned(),
            package_digest: "package-digest".to_owned(),
            activation_id: "3f2a7c1e-9b4d-4e8a-a1c6-5d0e7f9b2c41".to_owned(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
        },
        "test",
        RegistryLockKey::derive("action-admission").unwrap(),
        duration,
        crate::audit::test_support::capturing(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![0x81; 32].into(),
            )
            .unwrap(),
        )
        .0,
    ));
    match mutations {
        Some(mutations) => service.with_postgres_mutations(Arc::new(mutations)),
        None => service,
    }
}

struct UnreadRevisions;
impl RevisionReadService for UnreadRevisions {
    fn detail(
        &self,
        _request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        panic!("admission refuses before a revision is read")
    }

    fn list(
        &self,
        _request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        panic!("admission refuses before revisions are listed")
    }
}

struct Ready;
impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}
struct NoopRecords;
impl RecordReadService for NoopRecords {
    fn get(
        &self,
        _: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async { Ok(None) })
    }
    fn list(
        &self,
        _: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        Box::pin(async { Err(ReadServiceError::Unavailable) })
    }
    fn lookup(
        &self,
        _: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async { Ok(None) })
    }
    fn refusal(&self, _: RecordReadRefusal) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn action_without_default_selects_by_fit_and_refuses_ambiguity() {
    let source = PROJECT.replace("    default: true\n", "");
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let service = service_for(registry.clone(), true);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    assert!(route.default_access_profile.is_none());
    let authorized = claims(
        "registry_principal",
        ["case.rename"],
        Some("case-management"),
        true,
    );
    // Only `registrar` is granted on this action, or if multiple profiles admit
    // without a default, ambiguity names them.
    let result = authorize_action_checked(&service, route, &authorized, &QueryOptions::default());
    match result {
        Ok(surface) => assert_eq!(surface.context.selected_profile(), "registrar"),
        Err(ActionAdmissionError::Ambiguous(profiles)) => assert!(profiles.len() >= 2),
        Err(other) => panic!("unexpected action admission error: {other:?}"),
    }
    let explicit = QueryOptions::parse(Some("accessProfile=registrar"), false).unwrap();
    assert_eq!(
        authorize_action(&service, route, &authorized, &explicit)
            .unwrap()
            .context
            .selected_profile(),
        "registrar"
    );
}

#[test]
fn fixed_action_optional_values_reject_explicit_null_in_schema_and_admission() {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    project.actions[0].inputs[1].required = false;
    project.entities[0].fields[0].required = false;
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let action = &registry.actions().actions[0];
    let schema = crate::artifacts::openapi_action_input_schema(action);
    let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
    let mut body = json!({
        "input": {"caseId": "00000000-0000-4000-8000-000000000001"},
        "preconditions": {"caseId": {"ifMatch": "\"opaque\""}}
    });
    assert!(validator.is_valid(&body));
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            &serde_json::to_vec(&body).unwrap()
        ),
        "/input/newLabel"
    );
    body["input"]["newLabel"] = json!("Changed");
    assert!(validator.is_valid(&body));
    assert!(parse_body(
        &registry,
        action,
        ActionRouteKind::Invoke,
        &serde_json::to_vec(&body).unwrap()
    )
    .is_ok());
    body["input"]["newLabel"] = Value::Null;
    assert!(!validator.is_valid(&body));
    assert_eq!(
        parse_error_path(
            &registry,
            action,
            ActionRouteKind::Invoke,
            &serde_json::to_vec(&body).unwrap()
        ),
        "/input/newLabel"
    );
}

#[tokio::test]
async fn correlated_evidence_problem_exposes_only_a_safe_declared_capability_path() {
    for capability in [Some("declared-status".to_owned()), None] {
        let response = mutation_problem(MutationError::ActionEvidenceFailure {
            capability: capability.clone(),
            failure: crate::mutation::EvidenceFailure::Dependency(
                crate::action_evidence_client::EvidenceRecoveryClass::NotAccepted,
            ),
        });
        let correlation = crate::correlation::RequestCorrelation::breg_created();
        let response =
            crate::correlation::finish_response(response, &correlation, "POST", Instant::now());
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let body = parse_json_strict(&bytes).unwrap();
        assert_eq!(body["code"], "action.evidence-failed");
        assert_eq!(
            body["detail"],
            "The declared Evidence dependency could not be accepted."
        );
        assert_eq!(body["traceId"], correlation.trace_id().as_str());
        if capability.is_some() {
            assert_eq!(body["fieldPath"], "/evidence/declared-status");
        } else {
            assert!(body.get("fieldPath").is_none());
        }
        assert!(body.get("selectors").is_none());
        assert!(body.get("provider").is_none());
    }
}

#[tokio::test]
async fn task_record_reads_intersect_profile_with_composed_proposal_scope() {
    let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
    project.access_profiles.push(serde_json::from_value(json!({
        "id":"task-reader","principalClaim":"registry_principal","actorKind":"agent",
        "requesterClients":["agent-client"],"requiredScopes":["case.read"],"requiredPurposes":["case-management"],
        "taskGrant":{"sourceIssuer":"https://casework.example"},"permissions":{"records":[{
            "recordType":"case","operations":["get","list"],"readableFields":["label","region"],
            "rowBoundaries":[{"field":"region","claim":"grantRegion","operator":"equals"}]}]}
    })).unwrap());
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let service = service_for(registry.clone(), true);
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = json!({"aud":audience,"sub":"citizen","azp":"agent-client","registry_principal":"citizen",
        "registry_actor_kind":"agent","registry_purpose":"case-management","scope":"case.read",
        "registry_grant_id":"00000000-0000-4000-8000-0000000000bc","registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":audience,"registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":[
            {"collection":"cases","operations":["get","list"]},
            {"collection":"proposal:00000000-0000-4000-8000-0000000000bd","operations":["get","edit","list"]}]},
        "identity":{"grantRegion":"north"},"grantRegion":"south"});
    let claims = auth
        .authenticate(&idp.mint_token(token.clone()))
        .await
        .unwrap();
    let profile = &registry.entities()["case"].access_profiles["task-reader"];
    let binding = task_grant_binding(profile, &claims)
        .expect("composed independently scoped bounds are admitted")
        .unwrap();
    assert_eq!(binding.subjects()["grantRegion"], json!("north"));
    let route = registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == "case" && route.operation == Operation::Get)
        .unwrap();
    let options = QueryOptions::parse(Some("accessProfile=task-reader"), false).unwrap();
    assert!(authorize_route(&service, route, &claims, &options).is_some());
    let patch = registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == "case" && route.operation == Operation::Patch);
    assert!(
        patch.is_none_or(|route| authorize_route(&service, route, &claims, &options).is_none()),
        "extra bounds cannot create profile permissions"
    );
    for permissions in [
        json!([{"collection":"proposal:00000000-0000-4000-8000-0000000000bd","operations":["get","edit"]}]),
        json!([{"collection":"cases","operations":["get"]}]),
    ] {
        let mut wrong = token.clone();
        wrong["registry_grant_bounds"]["permissions"] = permissions;
        let claims = auth.authenticate(&idp.mint_token(wrong)).await.unwrap();
        assert!(
            task_grant_binding(profile, &claims).is_err(),
            "missing profile powers remain refused"
        );
    }
    let mut wrong = token;
    wrong["registry_grant_source_issuer"] = json!("https://other.example");
    let claims = auth.authenticate(&idp.mint_token(wrong)).await.unwrap();
    assert!(task_grant_binding(profile, &claims).is_err());
}

/// The Proposal the fixture token's review-context bound names.
const BOUND_GRANT_PROPOSAL_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_00d1);

/// One task profile per task-grant admission site (Record reads, immediate
/// Invoke, Proposal Start, Proposal review-record read), each accepting two
/// purposes. The request purpose is read from a claim other than the grant's
/// contextual purpose claim, as the claim mapping allows, so one verified
/// token can carry a grant for one principal or purpose and a request for
/// another.
struct BoundGrantFixture {
    registry: Arc<CompiledRegistry>,
    auth: RegistryAuthenticator,
    idp: MockIdp,
    token: Value,
}

impl BoundGrantFixture {
    async fn start() -> Self {
        let mut project = parse_project_yaml(PROJECT.as_bytes()).unwrap();
        let mut proposed = project.actions[0].clone();
        proposed.id = "propose-rename".into();
        proposed.execution = serde_json::from_value(json!({"mode":"proposal","proposal":{"review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"},
            "reviewContext":{"id":"rename-context","fields":{
                "currentLabel":{"type":"record","input":"case-ref","field":"label"},
                "proposedLabel":{"type":"input","input":"case-label"}}}}})).unwrap();
        project.actions.push(proposed);
        let task = json!({"principalClaim":"registry_principal","actorKind":"agent","requesterClients":["agent-client"],
            "requiredScopes":["case.rename"],"requiredPurposes":["case-management","case-audit"],
            "taskGrant":{"sourceIssuer":"https://casework.example"}});
        let region = json!([{"field":"region","claim":"grantRegion","operator":"equals"}]);
        for (id, permissions) in [
            (
                "task-reader",
                json!({"records":[{"recordType":"case","operations":["get"],
                "readableFields":["label","region"],"rowBoundaries":region}]}),
            ),
            (
                "task-invoker",
                json!({"actions":[{"action":"rename-case","operations":["invoke"],
                "targets":[{"recordType":"case","rowBoundaries":region}],"results":["renamed"]}]}),
            ),
            (
                "task-proposer",
                json!({"actions":[{"action":"propose-rename","operations":["start"],
                "targets":[{"recordType":"case","rowBoundaries":region}]}]}),
            ),
            (
                "task-reviewer",
                json!({"records":[{"recordType":"case","operations":["get"],
                "readableFields":["label"],"rowBoundaries":region}],
                "proposals":[{"action":"propose-rename","operations":["get-review-context"],
                "readableContextFields":["currentLabel","proposedLabel"],
                "targets":[{"recordType":"case","rowBoundaries":region}]}]}),
            ),
        ] {
            let mut profile = task.clone();
            profile["id"] = json!(id);
            profile["permissions"] = permissions;
            project
                .access_profiles
                .push(serde_json::from_value(profile).unwrap());
        }
        let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
        Self::with_registry(registry).await
    }

    /// The task token and authenticator for any registry whose task profiles
    /// read `registry_principal` and accept the `case-management` purpose.
    async fn with_registry(registry: Arc<CompiledRegistry>) -> Self {
        let idp = MockIdp::start().await;
        let audience = "urn:example:breg";
        let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
        verifier.allowed_clients = vec!["agent-client".into()];
        let auth = RegistryAuthenticator::new(
            &registry,
            verifier,
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
            AuthorityClaimConfig::new("registry_principal", Some("request_purpose".into())),
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = json!({"aud":audience,"sub":"citizen","azp":"agent-client","registry_principal":"citizen",
            "registry_actor_kind":"agent","registry_purpose":"case-management","request_purpose":"case-management",
            "scope":"case.rename","exp":now+900,"registry_grant_id":"00000000-0000-4000-8000-0000000000be",
            "registry_approver":"h:approver","registry_grant_source_issuer":"https://casework.example",
            "registry_grant_client":"agent-client","registry_grant_resource":audience,"registry_grant_exp":now+600,
            "registry_grant_bounds":{"type":"breg","permissions":[
                {"collection":"cases","operations":["get"]},
                {"collection":"action:rename-case","operations":["invoke"]},
                {"collection":"action:propose-rename","operations":["start"]},
                {"collection":format!("proposal:{BOUND_GRANT_PROPOSAL_ID}"),"operations":["get-review-context"]}]},
            "identity":{"grantRegion":"north"}});
        Self {
            registry,
            auth,
            idp,
            token,
        }
    }

    /// The matching token, then the grant naming another principal, then the
    /// matching grant on a request for another purpose the profile also
    /// allows. The authenticator takes a grant request's purpose from the
    /// grant, so the last is built directly to exercise the route guard.
    async fn variants(&self) -> [VerifiedRequestClaims; 3] {
        let mut other_principal = self.token.clone();
        other_principal["registry_principal"] = json!("someone-else");
        let mut verified = Vec::new();
        for token in [self.token.clone(), other_principal] {
            verified.push(
                self.auth
                    .authenticate(&self.idp.mint_token(token))
                    .await
                    .unwrap(),
            );
        }
        let other_purpose = verified[0].clone().with_purpose_for_test("case-audit");
        verified.push(other_purpose);
        verified.try_into().unwrap()
    }
}

#[tokio::test]
async fn task_record_reads_bind_the_grant_to_the_request_principal_and_purpose() {
    let fixture = BoundGrantFixture::start().await;
    let [matched, other_principal, other_purpose] = fixture.variants().await;
    let service = service_for(fixture.registry.clone(), true);
    let profile = &fixture.registry.entities()["case"].access_profiles["task-reader"];
    let route = fixture
        .registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == "case" && route.operation == Operation::Get)
        .unwrap();
    let options = QueryOptions::parse(Some("accessProfile=task-reader"), false).unwrap();
    assert!(matches!(task_grant_binding(profile, &matched), Ok(Some(_))));
    assert!(authorize_route(&service, route, &matched, &options).is_some());
    for (case, claims) in [("principal", &other_principal), ("purpose", &other_purpose)] {
        assert!(
            task_grant_binding(profile, claims).is_err(),
            "a grant for another {case} is not bound to this request"
        );
        assert!(
            authorize_route(&service, route, claims, &options).is_none(),
            "a grant for another {case} cannot read the record"
        );
    }
}

#[tokio::test]
async fn task_granted_invoke_binds_the_grant_to_the_request_principal_and_purpose() {
    let fixture = BoundGrantFixture::start().await;
    let [matched, other_principal, other_purpose] = fixture.variants().await;
    let service = service_for(fixture.registry.clone(), true);
    let route = fixture
        .registry
        .actions()
        .routes
        .iter()
        .find(|route| route.action_id == "rename-case" && route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let options = QueryOptions::parse(Some("accessProfile=task-invoker"), false).unwrap();
    assert!(authorize_action(&service, route, &matched, &options).is_some());
    for (case, claims) in [("principal", &other_principal), ("purpose", &other_purpose)] {
        assert!(
            authorize_action(&service, route, claims, &options).is_none(),
            "a grant for another {case} cannot invoke the Action"
        );
    }
}

#[tokio::test]
async fn task_granted_proposal_start_binds_the_grant_to_the_request_principal_and_purpose() {
    use crate::postgres::ProposalAuthorityOperation;
    let fixture = BoundGrantFixture::start().await;
    let [matched, other_principal, other_purpose] = fixture.variants().await;
    let action = fixture
        .registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "propose-rename")
        .unwrap();
    let admit = |claims: &VerifiedRequestClaims| {
        super::super::proposals::authorize(
            &fixture.registry,
            action,
            claims,
            Some("task-proposer"),
            ProposalAuthorityOperation::Start,
            None,
            super::super::proposals::PartySelection::Any,
        )
    };
    assert!(admit(&matched).is_some_and(|authority| authority.task_grant.is_some()));
    for (case, claims) in [("principal", &other_principal), ("purpose", &other_purpose)] {
        assert!(
            admit(claims).is_none(),
            "a grant for another {case} cannot start a Proposal"
        );
    }
}

/// The review-record read binds the grant to each Record profile it reads,
/// independently of the Proposal admission that precedes it. `None` here is
/// answered with the concealed `404` the record route gives.
#[tokio::test]
async fn task_review_record_reads_bind_the_grant_to_the_request_principal_and_purpose() {
    use crate::{model::ProposalOperation, postgres::ProposalAuthorityOperation};
    let fixture = BoundGrantFixture::start().await;
    let [matched, other_principal, other_purpose] = fixture.variants().await;
    let action = fixture
        .registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "propose-rename")
        .unwrap();
    let operation = ProposalOperation::GetReviewContext;
    let admit = |claims: &VerifiedRequestClaims| {
        super::super::proposals::authorize(
            &fixture.registry,
            action,
            claims,
            Some("task-reviewer"),
            ProposalAuthorityOperation::Lifecycle(operation),
            Some(BOUND_GRANT_PROPOSAL_ID),
            super::super::proposals::PartySelection::Any,
        )
    };
    let authority = admit(&matched).expect("the matching grant opens the review context");
    let records = |claims: &VerifiedRequestClaims| {
        super::super::proposals::review_record_authorities(
            &fixture.registry,
            action,
            claims,
            &authority,
            operation,
            None,
            &HeaderMap::new(),
        )
    };
    for (case, claims) in [("principal", &other_principal), ("purpose", &other_purpose)] {
        assert!(
            records(claims).is_none(),
            "a grant for another {case} cannot read the review record"
        );
        assert!(
            admit(claims).is_none(),
            "a grant for another {case} cannot open the review context"
        );
    }
    assert!(records(&matched).is_some_and(|records| records["case"].context.task_grant().is_some()));
}

/// Release reads bind the grant to the dataset profile. Dispatch answers
/// `ProfileAdmission` with the concealed `404` the record route gives for the
/// same reason.
#[tokio::test]
async fn task_statistics_reads_bind_the_grant_to_the_request_principal_and_purpose() {
    use super::super::statistics::{authorize_with_reason, Kind};
    use crate::audit::ReadRefusalReason;
    let source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"task-statistics","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://statistics.example.test","timezone":"UTC"},
        "datasets":{"records": {}},
        "recordTypes":{"record": {"primaryDataset":"records","route":"records","mutationMode":"mutable",
            "fields":[{"id":"active","type":"boolean","required":true,"classification":"internal"},
                {"id":"occurred-on","type":"date","required":true,"classification":"internal"}]}},
        "accessProfiles":{
            "publisher": {"principalClaim":"registry_principal","requiredScopes":"unrestricted","permissions":{
                "records":[{"recordType":"record","operations":["list"],"rowBoundaries":"unrestricted","allowCount":true,
                    "readableFields":["active","occurred-on"],"filterableFields":["active","occurred-on"]}],
                "datasets":[{"dataset":"counts","operations":["publish","read-releases"]}]}},
            "task-reader": {"principalClaim":"registry_principal","actorKind":"agent",
                "requesterClients":["agent-client"],"requiredScopes":["statistics:read"],
                "requiredPurposes":["case-management","case-audit"],
                "taskGrant":{"sourceIssuer":"https://casework.example"},
                "permissions":{"datasets":[{"dataset":"counts","operations":["read-releases"]}]}}},
        "statisticalDatasets":{"counts": {"recordType":"record","population":{"field":"active","equals":true},
            "period":{"type":"flow","field":"occurred-on","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["active"],"disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}}}}});
    let project =
        crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let mut fixture = BoundGrantFixture::with_registry(registry).await;
    fixture.token["scope"] = json!("statistics:read");
    let [matched, other_principal, other_purpose] = fixture.variants().await;
    let service = service_for(fixture.registry.clone(), false);
    let dataset = &fixture.registry.statistical_datasets()["counts"];
    let read = |claims: &VerifiedRequestClaims| {
        authorize_with_reason(&service, dataset, Kind::Series, claims, Some("task-reader"))
    };
    for (case, claims) in [("principal", &other_principal), ("purpose", &other_purpose)] {
        assert_eq!(
            read(claims).err().and_then(|err| match err {
                RouteAdmissionError::Refused(refusal) => Some(refusal.reason),
                RouteAdmissionError::Ambiguous(_) => None,
            }),
            Some(ReadRefusalReason::ProfileAdmission),
            "a grant for another {case} cannot read released statistics"
        );
    }
    assert!(read(&matched).is_ok_and(|context| context.task_grant().is_some()));
}

#[test]
fn availability_accepts_partial_inputs_but_requires_one_declared_reference() {
    let registry = compiled();
    let action = &registry.actions().actions[0];
    let id = "00000000-0000-4000-8000-000000000101";
    let valid = json!({"targetInput":"caseId","input":{"caseId":id}});
    let parsed = parse_body(
        &registry,
        action,
        ActionRouteKind::Availability,
        &serde_json::to_vec(&valid).unwrap(),
    )
    .unwrap();
    assert_eq!(parsed.target_input.as_deref(), Some("case-ref"));
    assert_eq!(
        parsed.input,
        json!({"case-ref":id}).as_object().unwrap().clone()
    );
    assert!(parsed.preconditions.is_empty());
    for (body, path) in [
        (json!({"input":{"caseId":id}}), "/targetInput"),
        (
            json!({"targetInput":"case-ref","input":{"caseId":id}}),
            "/targetInput",
        ),
        (
            json!({"targetInput":"newLabel","input":{"caseId":id}}),
            "/targetInput",
        ),
        (json!({"targetInput":"caseId","input":{}}), "/input/caseId"),
        (
            json!({"targetInput":"caseId","input":{"caseId":null}}),
            "/input/caseId",
        ),
        (
            json!({"targetInput":"caseId","input":{"caseId":"wrong"}}),
            "/input/caseId",
        ),
        (
            json!({"targetInput":"caseId","input":{"caseId":id,"newLabel":42}}),
            "/input/newLabel",
        ),
        (
            json!({"targetInput":"caseId","input":{"caseId":id,"secret":"value"}}),
            "/input",
        ),
        (
            json!({"targetInput":"caseId","input":{"caseId":id},"preconditions":{}}),
            "",
        ),
    ] {
        assert_eq!(
            parse_error_path(
                &registry,
                action,
                ActionRouteKind::Availability,
                &serde_json::to_vec(&body).unwrap()
            ),
            path
        );
    }
}

struct AvailabilityReadProbe {
    calls: std::sync::atomic::AtomicUsize,
    selected_fields: BTreeSet<String>,
    response: Result<Option<HeldReadResponse>, ReadServiceError>,
}
impl RecordReadService for AvailabilityReadProbe {
    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(request.context.selected_profile(), "registrar");
        assert_eq!(request.operation_id, "records.case.get");
        assert_eq!(request.representation, CursorRepresentation::Json);
        assert_eq!(request.selected_fields, self.selected_fields);
        let response = self.response.clone();
        Box::pin(async move { response })
    }
    fn list(
        &self,
        _: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        panic!("availability must never list records")
    }
    fn lookup(
        &self,
        _: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        panic!("availability must use the authorized direct GET")
    }
}

#[tokio::test]
async fn availability_compares_a_current_date_guard_against_the_registry_local_date() {
    let id = "00000000-0000-4000-8000-000000000102";
    let source = PROJECT
        .replace("canonicalBaseIri: https://action-admission.example.test}", "canonicalBaseIri: https://action-admission.example.test, timezone: Asia/Colombo}")
        .replace("      - {id: region, type: string, maximumLength: 20, required: true, classification: internal}\n",
            "      - {id: region, type: string, maximumLength: 20, required: true, classification: internal}\n      - {id: opens-on, apiName: opensOn, type: date, required: true, classification: internal}\n")
        .replace("    plan:\n", "    commitGuards:\n      targets: [{input: case-ref, when: {field: opens-on, atLeast: {today: {}}}}]\n    plan:\n");
    let mut project = parse_project_yaml(source.as_bytes()).unwrap();
    let permission = json!({"recordType":"case","operations":["get"],"readableFields":["label","region","opens-on"],"rowBoundaries":"unrestricted"});
    let at = profile_position(&project, "registrar");
    let mut profile = serde_json::to_value(&project.access_profiles[at]).unwrap();
    profile["permissions"]["records"] = json!([permission]);
    project.access_profiles[at] = serde_json::from_value(profile).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let late_evening_utc = time::macros::datetime!(2026-10-30 23:30 UTC);
    // Colombo is already on 31 October at 23:30 UTC.
    for (opens_on, expected) in [("2026-10-31", true), ("2026-10-30", false)] {
        let auth_service = service_for(registry.clone(), true);
        let mut service = service_for(registry.clone(), false);
        service.records = Arc::new(AvailabilityReadProbe {
            calls: std::sync::atomic::AtomicUsize::new(0),
            selected_fields: BTreeSet::from(["opens-on".into(), "region".into()]),
            response: Ok(Some(
                HeldReadResponse::from_json(&json!({"data":{
                    "recordId":id,"revisionId":"7",
                    "domainData":{"label":"Ready","region":"north","opensOn":opens_on}
                }}))
                .unwrap(),
            )),
        });
        let claims = claims(
            "registry_principal",
            ["case.rename", "case.supervise"],
            Some("case-management"),
            true,
        );
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| route.kind == ActionRouteKind::Availability)
            .unwrap();
        let options = QueryOptions::default();
        let surface = authorize_action(&auth_service, route, &claims, &options).unwrap();
        let result = availability::observe(
            &service,
            &surface,
            &claims,
            &HeaderMap::new(),
            json!({"case-ref":id,"case-label":"Renamed"})
                .as_object()
                .unwrap(),
            "case-ref",
            &RequestCorrelation::breg_created(),
            late_evening_utc,
        )
        .await
        .unwrap();
        assert_eq!(result.value()["available"], json!(expected), "{opens_on}");
    }
}

#[tokio::test]
async fn availability_never_probes_hidden_fields_or_borrows_another_profiles_reads() {
    let id = "00000000-0000-4000-8000-000000000101";
    // Keep wire field names different from logical IDs to exercise both mappings.
    let source = PROJECT.replace("{id: label, type:", "{id: label, apiName: displayLabel, type:")
        .replace("    plan:\n", "    commitGuards:\n      targets: [{input: case-ref, when: {field: label, equals: Ready}}]\n    plan:\n");
    for (reads, readable, expected, expected_reads) in [
        (true, vec!["label", "region"], Some(true), 1),
        (true, vec!["label"], None, 0),
        (true, vec!["region"], None, 0),
        (false, vec!["label", "region"], None, 0),
    ] {
        let mut project = parse_project_yaml(source.as_bytes()).unwrap();
        let permission = json!({"recordType":"case","operations":["get"],"readableFields":readable,"rowBoundaries":"unrestricted"});
        let owner = profile_position(&project, if reads { "registrar" } else { "supervisor" });
        let mut profile = serde_json::to_value(&project.access_profiles[owner]).unwrap();
        profile["permissions"]["records"] = json!([permission]);
        project.access_profiles[owner] = serde_json::from_value(profile).unwrap();
        let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
        let auth_service = service_for(registry.clone(), true);
        let mut service = service_for(registry.clone(), false);
        let probe = Arc::new(AvailabilityReadProbe {
            calls: std::sync::atomic::AtomicUsize::new(0),
            selected_fields: BTreeSet::from(["label".into(), "region".into()]),
            response: Ok(Some(
                HeldReadResponse::from_json(&json!({"data":{
                    "recordId":id,"revisionId":"7",
                    "domainData":{"displayLabel":"Ready","region":"north"}
                }}))
                .unwrap(),
            )),
        });
        service.records = probe.clone();
        let claims = claims(
            "registry_principal",
            ["case.rename", "case.supervise"],
            Some("case-management"),
            true,
        );
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| route.kind == ActionRouteKind::Availability)
            .unwrap();
        let options = QueryOptions::default();
        let surface = authorize_action(&auth_service, route, &claims, &options).unwrap();
        let result = availability::observe(
            &service,
            &surface,
            &claims,
            &HeaderMap::new(),
            json!({"case-ref":id,"case-label":"Renamed"})
                .as_object()
                .unwrap(),
            "case-ref",
            &RequestCorrelation::breg_created(),
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
        assert_eq!(result.value()["available"], json!(expected));
        assert_eq!(
            result.value()["observedRevision"],
            if expected.is_some() {
                json!(7)
            } else {
                Value::Null
            }
        );
        assert_eq!(
            probe.calls.load(std::sync::atomic::Ordering::SeqCst),
            expected_reads
        );
    }
}
