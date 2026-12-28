// SPDX-License-Identifier: Apache-2.0
//! Exercise the public SDK and the signed HTTP boundary over the real database.
//! Only the identity provider and its invented people are test fixtures.

use super::{
    action_claims,
    client_http::{ClientFixture, ClientHttp},
};
use registry_breg::api::authenticated_router;
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::postgres::PostgresRecordMutationService;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegActionReceipt, BRegActionTargetConditionsRequest,
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegPatchRequest, BRegPreparedAction,
    BRegRecordFormat, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig, BearerToken,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

#[path = "grouped_approval.rs"]
mod grouped_approval;

const RESIDENTS: &[u8] =
    include_bytes!("../../../../products/breg/examples/residents/registry.yaml");
const EVENTS: &[u8] =
    include_bytes!("../../../../products/breg/examples/event-permits/registry.yaml");
const ISSUER: &str = "https://identity.municipal.example.test";
const AUDIENCE: &str = "urn:breg:submissions";

struct Submission {
    fixture: ClientFixture,
    idp: MockIdp,
    http: ClientHttp,
}

impl Submission {
    async fn start(
        source: &[u8],
        name: &str,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let project = registry_breg::parse_project_yaml(source).unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        let fixture = ClientFixture::observing(registry, action_claims(), name, configure).await;
        let idp = MockIdp::start().await;
        let clients = BTreeMap::from([
            ("counter".to_owned(), ActorKind::Human),
            ("permit-worker".to_owned(), ActorKind::Service),
            ("other-worker".to_owned(), ActorKind::Service),
        ]);
        let mut verifier = oidc_verifier_config(ISSUER.to_owned(), vec![AUDIENCE.to_owned()]);
        verifier.allowed_clients = clients.keys().cloned().collect();
        let jwks = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let issuer = AuthenticatorIssuer::new("primary", verifier, jwks)
            .with_declared_kinds(DeclaredKinds::Clients(clients));
        let purpose = registry_breg::authority::authority_inventory(&fixture.registry)
            .unwrap()
            .purpose_required
            .then(|| "registry_purpose".to_owned());
        let auth = RegistryAuthenticator::with_issuers(
            &fixture.registry,
            vec![issuer],
            AuthorityClaimConfig::new("sub", purpose),
        )
        .unwrap();
        let http =
            ClientHttp::listen(authenticated_router(fixture.service(), Arc::new(auth))).await;
        Self { fixture, idp, http }
    }

    fn client(&self, client: &str, person: &str, scope: &str) -> BaseRegistryClient {
        let purpose = (scope == "registry:events:file").then_some("event-permits");
        self.client_with_purpose(client, person, scope, purpose)
    }

    fn client_with_purpose(
        &self,
        client: &str,
        person: &str,
        scope: &str,
        purpose: Option<&str>,
    ) -> BaseRegistryClient {
        let mut claims =
            json!({"iss":ISSUER,"aud":AUDIENCE,"sub":person,"azp":client,"scope":scope});
        if let Some(purpose) = purpose {
            claims["registry_purpose"] = json!(purpose);
        }
        let token = self.idp.mint_token(claims);
        let config =
            BaseRegistryClientConfig::new_without_peer_policy(self.http.base_url.parse().unwrap())
                .with_maximum_mutation_retries(0);
        BaseRegistryClient::new(config)
            .unwrap()
            .with_bearer_token(BearerToken::new(token).unwrap())
    }

    async fn finish(self) {
        drop(self.http);
        self.fixture.finish().await;
    }
}

fn key() -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(Uuid::new_v4().to_string()).unwrap()
}

async fn invoke(client: &BaseRegistryClient, action: &str, input: Value) -> BRegActionReceipt {
    let inputs = input.as_object().unwrap();
    let contract = client
        .registry_contract(Some("counter"))
        .await
        .unwrap()
        .value;
    let binding = contract.select_action(action, "counter").unwrap();
    let conditions = if let Some(id) = inputs.get("applicationId") {
        let request = BRegActionTargetConditionsRequest::new(
            &binding,
            json!({"applicationId":id}).as_object().unwrap().clone(),
        )
        .unwrap();
        Some(
            client
                .action_target_conditions(&binding, &request)
                .await
                .unwrap()
                .value,
        )
    } else {
        None
    };
    let request =
        BRegActionInvocationRequest::new(&binding, inputs.clone(), conditions.as_ref()).unwrap();
    let original = key();
    let prepared = client
        .prepare_action(&binding, &request, &original)
        .unwrap();
    let first = client
        .invoke_action(&binding, &request, &original)
        .await
        .unwrap()
        .value;
    let saved = BRegPreparedAction::from_slice(prepared.as_bytes()).unwrap();
    let restored = client
        .recover_action(&binding, &saved, inputs, &original)
        .unwrap();
    assert_eq!(
        client
            .invoke_action(&binding, &restored, &original)
            .await
            .unwrap()
            .value,
        first
    );
    assert_eq!(
        client
            .lookup_action_receipt(&binding, &saved, inputs, &original)
            .await
            .unwrap()
            .value,
        first
    );
    first
}

#[tokio::test]
async fn changed_address_notifies_once_without_disclosing_the_address() {
    let service = Submission::start(RESIDENTS, "change-notices", |service| service).await;
    let client = service.client("counter", "registrar", "registry:residents:write");
    let metadata = client
        .registry_contract(Some("counter"))
        .await
        .unwrap()
        .value;
    let BRegDirectWrite::Create(create) = metadata
        .select_direct_write("records.resident.create", "counter")
        .unwrap()
    else {
        panic!("expected create")
    };
    let BRegDirectWrite::Patch(patch) = metadata
        .select_direct_write("records.resident.patch", "counter")
        .unwrap()
    else {
        panic!("expected patch")
    };
    let request = BRegCreateRequest::new(
        json!({"street":"Orchid Street"})
            .as_object()
            .unwrap()
            .clone(),
    )
    .unwrap();
    let record = client
        .create_record(&create, &request, &key(), BRegRecordFormat::Json)
        .await
        .unwrap();
    let id = Uuid::parse_str(&record.value.data.record_id).unwrap();
    assert!(service.fixture.committed_events().await.is_empty());
    let update = BRegPatchRequest::builder()
        .replace("street", json!("Pear Street"))
        .unwrap()
        .build()
        .unwrap();
    let op = key();
    for _ in 0..2 {
        client
            .patch_record(
                &patch,
                id,
                record.metadata.etag().unwrap(),
                &update,
                &op,
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
    }
    let events = service.fixture.committed_events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "address_changed");
    assert_eq!(events[0].subject.revision(), 2);
    assert_eq!(events[0].data["recordId"], json!(id));
    assert_eq!(events[0].data["values"], json!({}));
    assert!(!events[0].data.to_string().contains("Street"));
    service.finish().await;
}

// Pin the consumer's independently computed canonical v1 descriptors.
// The replacement form adds previousRevision = "replacesRevision".
const FILING: &str = "sha256:6fe5a53e46d12566034dfb585be1dd3007abfe07d5c9ed863cca563abdb78fd0";
const REPLACEMENT: &str = "sha256:d64149c66218eecf9a21f5b8eb1a83337cf7a80fa10e2bcd294d01863da7013b";

async fn filing_digests(client: &BaseRegistryClient, profile: &str) -> Vec<String> {
    let contract = client.registry_contract(Some(profile)).await.unwrap().value;
    let get = contract
        .operations()
        .iter()
        .find(|op| {
            op.source_record_type() == "application"
                && op.access_profile() == profile
                && matches!(op.kind(), registry_breg_client::BRegOperationKind::Get)
        })
        .unwrap();
    get.trusted_filing_digests().to_vec()
}

#[tokio::test]
async fn correction_predecessor_requires_a_trusted_writer_and_visible_field() {
    let source = std::str::from_utf8(EVENTS).unwrap();
    for variant in [
        source.replacen(
            "operations: [get]",
            "operations: [get, patch]\n          writableFields: [replaces-revision]",
            1,
        ),
        source.replace(
            "status: {value: withdrawn}",
            "status: {value: withdrawn}\n            replaces-revision: {fromSystem: previous-revision}",
        ),
        source.replace(
            "replaces-revision: {fromSystem: previous-revision}",
            "replaces-revision: {value: 2}",
        ),
        source.replace(
            "submitter-subject, replaces-revision]",
            "submitter-subject]",
        ),
    ] {
        assert_ne!(variant, source);
        let service = Submission::start(variant.as_bytes(), "submissions", |service| service).await;
        let worker = service.client("permit-worker", "worker", "registry:events:read");
        assert_eq!(filing_digests(&worker, "permit_review").await, [FILING]);
        service.finish().await;
    }
}

#[tokio::test]
async fn correction_predecessor_is_the_locked_revision_and_only_one_successor_wins() {
    let service = Submission::start(EVENTS, "submissions", |service| service).await;
    let clerk = service.client("counter", "clerk-8", "registry:events:file");
    let worker = service.client("permit-worker", "worker", "registry:events:read");
    let view = BRegRecordOptions::default()
        .access_profile("permit_review")
        .unwrap();
    assert!(filing_digests(&clerk, "counter").await.is_empty());
    let draft = invoke(
        &clerk,
        "save_draft",
        json!({"venue":"Hall","day":"2027-05-04"}),
    )
    .await;
    let id = draft.results()["application"]
        .record_identifier()
        .to_string();
    invoke(
        &clerk,
        "submit_application",
        json!({"applicationId":id,"venue":"Hall","day":"2027-05-04"}),
    )
    .await;
    let initial = worker
        .get_record("applications", &id, &view)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(initial.revision_id, "2");
    assert_eq!(
        initial.domain_data.get("replacesRevision"),
        Some(&Value::Null)
    );
    let contract = clerk
        .registry_contract(Some("counter"))
        .await
        .unwrap()
        .value;
    let binding = contract
        .select_action("resubmit_application", "counter")
        .unwrap();
    let target = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"applicationId":id}).as_object().unwrap().clone(),
    )
    .unwrap();
    let conditions = clerk
        .action_target_conditions(&binding, &target)
        .await
        .unwrap()
        .value;
    let request = |venue| {
        BRegActionInvocationRequest::new(
            &binding,
            json!({"applicationId":id,"venue":venue,"day":"2027-05-05"})
                .as_object()
                .unwrap()
                .clone(),
            Some(&conditions),
        )
        .unwrap()
    };
    let (a, b) = (request("East Hall"), request("West Hall"));
    let (a_key, b_key) = (key(), key());
    let (left, right) = tokio::join!(
        clerk.invoke_action(&binding, &a, &a_key),
        clerk.invoke_action(&binding, &b, &b_key)
    );
    let (winner, loser, stale, stale_key, venue) = match (left, right) {
        (Ok(ok), Err(err)) => (ok.value, err, &b, &b_key, "East Hall"),
        (Err(err), Ok(ok)) => (ok.value, err, &a, &a_key, "West Hall"),
        _ => panic!("a single successor must commit"),
    };
    assert_eq!(winner.results()["application"].revision(), 3);
    assert_eq!(loser.status(), Some(412));
    assert_eq!(
        clerk
            .invoke_action(&binding, stale, stale_key)
            .await
            .unwrap_err()
            .status(),
        Some(412)
    );
    let current = worker
        .get_record("applications", &id, &view)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(current.revision_id, "3");
    assert_eq!(current.domain_data["venue"], venue);
    assert_eq!(current.domain_data["replacesRevision"], 2);
    for field in [
        "submitterIssuer",
        "submitterClaim",
        "submitterSubject",
        "firstSubmittedAt",
    ] {
        assert_eq!(current.domain_data[field], initial.domain_data[field]);
    }
    assert_eq!(service.fixture.committed_events().await.len(), 2);
    let descriptors = filing_digests(&worker, "permit_review").await;
    service.finish().await;
    assert_eq!(descriptors, [FILING, REPLACEMENT]);
}

#[tokio::test]
async fn committed_submissions_capture_verified_identity_and_predecessor_once() {
    let service = Submission::start(EVENTS, "submissions", |service| service).await;
    let clerk = service.client("counter", "clerk-8", "registry:events:file");
    let worker = service.client("permit-worker", "worker", "registry:events:read");
    let wrong = service.client("other-worker", "worker", "registry:events:read");
    let view = BRegRecordOptions::default()
        .access_profile("permit_review")
        .unwrap();
    let draft = invoke(
        &clerk,
        "save_draft",
        json!({"venue":"East Hall","day":"2027-05-04"}),
    )
    .await;
    let id = draft.results()["application"]
        .record_identifier()
        .to_string();
    assert!(service.fixture.committed_events().await.is_empty());
    let submit = invoke(
        &clerk,
        "submit_application",
        json!({"applicationId":id,"venue":"East Hall","day":"2027-05-04","socialLevel":3}),
    )
    .await;
    assert_eq!(submit.results()["application"].revision(), 2);
    let initial = worker
        .get_record("applications", &id, &view)
        .await
        .unwrap()
        .value
        .data;
    let counter = BRegRecordOptions::default()
        .access_profile("counter")
        .unwrap();
    assert!(clerk
        .get_record("applications", &id, &counter)
        .await
        .is_ok());
    for purpose in [None, Some("registry-administration")] {
        let denied =
            service.client_with_purpose("counter", "clerk-8", "registry:events:file", purpose);
        let error = denied
            .get_record("applications", &id, &counter)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(403));
    }
    assert_eq!(initial.revision_id, "2");
    assert_eq!(initial.domain_data["status"], "submitted");
    assert_eq!(initial.domain_data["socialLevel"], 3);
    assert_eq!(initial.domain_data["submitterIssuer"], ISSUER);
    assert_eq!(initial.domain_data["submitterSubject"], "clerk-8");
    assert_eq!(initial.domain_data["submitterClaim"], "sub");
    assert!(wrong.get_record("applications", &id, &view).await.is_err());
    let second = service.client("counter", "clerk-9", "registry:events:file");
    let replace = invoke(
        &second,
        "resubmit_application",
        json!({"applicationId":id,"venue":"West Hall","day":"2027-05-05"}),
    )
    .await;
    assert_eq!(replace.results()["application"].revision(), 3);
    let current = worker
        .get_record("applications", &id, &view)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(current.revision_id, "3");
    assert_eq!(current.domain_data["submitterSubject"], "clerk-9");
    assert_eq!(
        current.domain_data["firstSubmittedAt"],
        initial.domain_data["firstSubmittedAt"]
    );
    assert_eq!(current.domain_data["replacesRevision"], 2);
    assert!(current
        .domain_data
        .get("socialLevel")
        .is_none_or(Value::is_null));
    invoke(&second, "withdraw_application", json!({"applicationId":id})).await;
    let events = service.fixture.committed_events().await;
    assert_eq!(events.len(), 2);
    assert_ne!(events[0].id, events[1].id);
    for (event, revision) in events.iter().zip([2, 3]) {
        assert_eq!(event.event_type, "application_submitted");
        assert_eq!(json!(event.subject)["recordRevision"], revision);
        assert_eq!(event.data["recordId"], id);
        assert!(!event.data.to_string().contains("clerk"));
        assert!(!event.data.to_string().contains("social"));
    }
    assert_eq!(events[0].data["values"], json!({"replaces-revision": null}));
    assert_eq!(events[1].data["values"], json!({"replaces-revision": 2}));
    service.finish().await;
}

#[tokio::test]
async fn an_unbound_review_cannot_authorize_an_immediate_action() {
    let service = Submission::start(EVENTS, "submissions", |service| service).await;
    let clerk = service.client("counter", "clerk-8", "registry:events:file");
    let worker = service.client("permit-worker", "worker", "registry:events:issue");
    let draft = invoke(
        &clerk,
        "save_draft",
        json!({"venue":"East Hall","day":"2027-05-04"}),
    )
    .await;
    let id = draft.results()["application"]
        .record_identifier()
        .to_string();
    invoke(
        &clerk,
        "submit_application",
        json!({"applicationId":id,"venue":"East Hall","day":"2027-05-04","socialLevel":3}),
    )
    .await;
    let binding = worker
        .registry_contract(Some("permit_issuer"))
        .await
        .unwrap()
        .value
        .select_action("issue_permit", "permit_issuer")
        .unwrap();
    let target = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"applicationId":id}).as_object().unwrap().clone(),
    )
    .unwrap();
    let conditions = worker
        .action_target_conditions(&binding, &target)
        .await
        .unwrap()
        .value;
    let inputs = json!({"applicationId":id,"band":"higher","approvalRequestId":Uuid::new_v4(),
        "approvalResultId":Uuid::new_v4(),"approvalSubmission":"{}"});
    let request = BRegActionInvocationRequest::new(
        &binding,
        inputs.as_object().unwrap().clone(),
        Some(&conditions),
    )
    .unwrap();
    let denied = worker
        .invoke_action(&binding, &request, &key())
        .await
        .unwrap_err();
    assert_eq!(denied.status(), Some(503));
    let after = clerk
        .get_record(
            "applications",
            &id,
            &BRegRecordOptions::default()
                .access_profile("counter")
                .unwrap(),
        )
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(after.revision_id, "2");
    assert_eq!(after.domain_data["status"], "submitted");
    assert_eq!(service.fixture.committed_events().await.len(), 1);
    service.finish().await;
}

#[tokio::test]
async fn startup_accepts_the_immediate_approval_authority_and_rejects_unknown_bindings() {
    use registry_breg::review_store::{
        verify_retained_bindings, RetainedReviewBindingError, ReviewAuthorityClient,
        ReviewAuthorityRegistry,
    };
    use registry_platform_httputil::StaticToken;
    use registry_review_client::{ReviewClient, ReviewClientConfig};

    let service = Submission::start(EVENTS, "submissions", |service| service).await;
    let fixture = &service.fixture;
    let binding = |name: &str| {
        let client = ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
            "http://127.0.0.1:9/".parse().unwrap(),
        ))
        .unwrap();
        let authority = ReviewAuthorityClient::new(
            name.to_owned(),
            client,
            Arc::new(StaticToken::new("unused".to_owned()).unwrap()),
            "producer".into(),
            "registry".into(),
            90,
            None,
            None,
        )
        .unwrap();
        ReviewAuthorityRegistry::new(BTreeMap::from([(name.to_owned(), Arc::new(authority))]))
            .unwrap()
    };
    verify_retained_bindings(
        &fixture.pool,
        &fixture.registry,
        Some(&binding("municipal")),
    )
    .await
    .unwrap();
    assert_eq!(
        verify_retained_bindings(
            &fixture.pool,
            &fixture.registry,
            Some(&binding("unrelated"))
        )
        .await,
        Err(RetainedReviewBindingError::Refused),
    );
    service.finish().await;
}

#[tokio::test]
async fn attendance_requires_the_additional_projection_and_is_absent_from_the_notice() {
    let source = include_bytes!(
        "../../../../products/breg/examples/event-permits-cross-office/registry.yaml"
    );
    let service = Submission::start(source, "submissions", |service| service).await;
    let clerk = service.client("counter", "clerk-8", "registry:events:file");
    let worker = service.client("permit-worker", "permit-worker", "registry:events:read");
    let draft = invoke(
        &clerk,
        "save_draft",
        json!({"venue":"Library","day":"2027-05-04"}),
    )
    .await;
    let id = draft.results()["application"]
        .record_identifier()
        .to_string();
    invoke(
        &clerk,
        "submit_application",
        json!({"applicationId":id,"venue":"Library","day":"2027-05-04","socialLevel":3,"attendance":240}),
    )
    .await;
    let options = |profile: &str| {
        BRegRecordOptions::default()
            .access_profile(profile)
            .unwrap()
    };
    let ordinary = worker
        .get_record("applications", &id, &options("permit_review"))
        .await
        .unwrap()
        .value
        .data;
    let mut extended = worker
        .get_record("applications", &id, &options("permit_review_attendance"))
        .await
        .unwrap()
        .value
        .data;
    let reduced = options("permit_review_attendance")
        .select([
            "status",
            "venue",
            "day",
            "socialLevel",
            "attendance",
            "firstSubmittedAt",
            "submitterIssuer",
            "submitterClaim",
            "submitterSubject",
        ])
        .unwrap();
    let current = worker
        .get_record("applications", &id, &reduced)
        .await
        .unwrap()
        .value
        .data;
    let mut expected = extended.clone();
    assert_eq!(
        expected.domain_data.remove("replacesRevision"),
        Some(Value::Null)
    );
    assert_eq!(current, expected);
    assert_eq!(extended.domain_data.remove("attendance"), Some(json!(240)));
    assert_eq!(extended, ordinary);
    let events = service.fixture.committed_events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].data["values"], json!({"replaces-revision": null}));
    assert!(!events[0].data.to_string().contains("attendance"));
    service.finish().await;
}
