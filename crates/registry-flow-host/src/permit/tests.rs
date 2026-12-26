// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
use registry_review_protocol::{ContentDigest, PolicyBinding};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

struct NoAuthority;

#[async_trait::async_trait]
impl TokenProvider for NoAuthority {
    async fn bearer_token(&self) -> std::result::Result<BearerToken, TokenError> {
        panic!("this request must fail before credential acquisition")
    }
}

fn installation() -> PermitInstallation {
    PermitInstallation {
        register_url: "http://127.0.0.1:38001/".parse().unwrap(),
        office_url: "http://127.0.0.1:38002/".parse().unwrap(),
        read_profile: "permit_review".into(),
        issue_profile: "permit_issuer".into(),
        producer_profile: "producer".into(),
        producer_id: "registry".into(),
        source: "events".into(),
        record_type: "application".into(),
        record_route: "applications".into(),
        policy: PolicyBinding {
            id: "street_event".into(),
            version: "1".into(),
            digest: ContentDigest::for_bytes(b"test policy"),
        },
        initiator_issuer: "https://issuer.example.test".into(),
        initiator_claim: "sub".into(),
        read_token: Arc::new(NoAuthority),
        issue_token: Arc::new(NoAuthority),
        office_token: Arc::new(NoAuthority),
    }
}

fn read() -> Invocation {
    Invocation {
        run: Uuid::new_v4(),
        step: "load".into(),
        operation: "register.read".into(),
        operation_key: Uuid::new_v4().to_string(),
        destination: "events".into(),
        audience: "urn:events".into(),
        service_role: "permit-worker".into(),
        binding_revision: "installed-1".into(),
        call: json!({"step":"load","operation":"register.read","projection":"permit_review",
                     "values":{"recordId":Uuid::new_v4(),"revision":2}}),
        protected: json!({"steps":{}}),
        deadline_seconds: None,
    }
}

#[tokio::test]
async fn read_has_no_prepared_mutation_and_cannot_override_the_projection_or_target() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut request = read();
    assert_eq!(owner.prepare(&request).await.unwrap(), None);
    request.call["projection"] = json!("all_fields");
    assert!(!owner.permits(&request).await);
    request.call["projection"] = json!("permit_review");
    request.call["url"] = json!("https://unrelated.example.test");
    assert!(!owner.permits(&request).await);
    assert!(matches!(
        owner.observe(&request, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}

#[tokio::test]
async fn neither_dispatch_nor_lookup_can_generate_a_missing_prepared_action() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut request = read();
    request.operation = "register.action".into();
    request.call = json!({"step":"load","operation":"register.action","action":"issue_permit",
        "values":{"application":"unverified", "approval":"unverified", "band":"lower"}});
    for mode in [Mode::Dispatch, Mode::Lookup] {
        assert!(matches!(
            owner.observe(&request, mode, None).await,
            Observation::Invalid
        ));
    }
}

#[test]
fn an_unbound_initiator_claim_cannot_be_installed() {
    let mut config = installation();
    config.initiator_claim.clear();
    assert!(PermitOwner::install(config).is_err());
}
