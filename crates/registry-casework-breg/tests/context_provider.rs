// SPDX-License-Identifier: Apache-2.0
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig, StaticToken};
use registry_casework_breg::*;
use registry_casework_core::*;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{
    io,
    sync::{Arc, Mutex},
};
use tracing::instrument::WithSubscriber;
use wiremock::{
    matchers::{body_json, header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};
const ID: &str = "00000000-0000-4000-8000-000000000001";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn export() -> BregContextExport {
    let mut schema = json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"urn:registry:breg:review-context:source:correct-address:address","x-registry-review-context":{"registryId":"registry","sourceNamespace":"source","actionId":"correct-address","contextId":"address"},"type":"object","additionalProperties":false,"required":["reference"],"properties":{"reference":{"type":"string","maxLength":128}}});
    let revision =
        sha256_uri(&registry_platform_canonical_json::canonicalize_json(&schema).unwrap());
    schema["x-registry-definition-revision"] = json!(revision);
    let schema_bytes = serde_json::to_string(&schema).unwrap();
    BregContextExport {
        api_version: DESCRIPTION_API_VERSION.into(),
        kind: DESCRIPTION_KIND.into(),
        source_namespace: "source".into(),
        action_id: "correct-address".into(),
        context_id: "address".into(),
        contract: ReviewContextContract {
            id: "urn:registry:breg:review-context:source:correct-address:address".into(),
            revision: ContentDigest::parse(&revision).unwrap(),
            schema_digest: ContentDigest::parse(&sha256_uri(schema_bytes.as_bytes())).unwrap(),
        },
        schema,
        schema_bytes,
    }
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    fn lines(&self) -> Vec<Value> {
        let text =
            String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("logs are UTF-8");
        text.lines()
            .map(|line| serde_json::from_str(line).expect("captured log line is JSON"))
            .collect()
    }
}

impl io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("log buffer poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn task_context_uses_only_its_distinct_profile_and_echoes_the_exact_request() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone())
        .with_task_grant_profile("task-context".into())
        .unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/registry"))
        .and(query_param("accessProfile", "task-context"))
        .and(header("authorization", "Bearer status-bearer"))
        .respond_with(response(json!({"metadataVersion":"2","id":"registry","version":"1","revision":DIGEST,"recordTypes":[],"operations":[],"proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":[],"get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},"actions":[{"actionId":"correct-address","accessProfile":"task-context","operations":["get-task-grant-context"],"readableInputs":[],"readableContextFields":["reference"]}]}})))
        .mount(&server)
        .await;
    let request = ServiceContextRequest {
        identity: identity.clone(),
        request_id: uuid::Uuid::from_u128(10),
        task_id: uuid::Uuid::from_u128(11),
        task_revision: 2,
        policy: PolicyBinding {
            id: "booking-review".into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        purpose: "task-grant".into(),
        fields: vec!["reference".into()],
    };
    let wire_request = json!({
        "expected":{"actionId":"correct-address","subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"contract":export.contract},
        "requestId":request.request_id,"taskId":request.task_id,"taskRevision":2,
        "policy":request.policy,"purpose":"task-grant","fields":["reference"]
    });
    Mock::given(method("POST"))
        .and(path(format!("/v1/proposals/{ID}/task-grant-context")))
        .and(query_param("accessProfile", "task-context"))
        .and(header("authorization", "Bearer status-bearer"))
        .and(body_json(wire_request.clone()))
        .respond_with(response(json!({"request":wire_request,"proposal":{"id":ID,"actionId":"correct-address","actionRevision":DIGEST,"submissionVersion":1,"revision":1,"effectDigest":DIGEST,"authority":"casework","policy":request.policy,"subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"context":{"reference":"native-proposal","contract":export.contract,"fields":{"reference":"REF-42"}},"reviewable":true}})))
        .mount(&server)
        .await;
    let observation = provider.task_grant_context(&request).await.unwrap();
    assert_eq!(observation.request, request);
    assert_eq!(
        observation.fields,
        std::collections::BTreeMap::from([("reference".into(), json!("REF-42"))])
    );
    assert!(observation.reviewable);
}

#[tokio::test]
async fn task_context_has_no_status_profile_fallback() {
    let server = MockServer::start().await;
    let export = export();
    let request = ServiceContextRequest {
        identity: identity(&export),
        request_id: uuid::Uuid::from_u128(10),
        task_id: uuid::Uuid::from_u128(11),
        task_revision: 2,
        policy: PolicyBinding {
            id: "booking-review".into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        purpose: "task-grant".into(),
        fields: vec!["reference".into()],
    };
    let provider = provider(&server, export);
    assert_eq!(
        provider.task_grant_context(&request).await,
        Err(ReviewContextError::Unsupported)
    );
    assert_eq!(
        provider.with_task_grant_profile("status".into()).err(),
        Some(ReviewContextError::Invalid)
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn task_context_refuses_invalid_and_unknown_fields_before_credentials_or_io() {
    let server = MockServer::start().await;
    let export = export();
    let provider = provider(&server, export.clone())
        .with_task_grant_profile("task-context".into())
        .unwrap();
    let request = ServiceContextRequest {
        identity: identity(&export),
        request_id: uuid::Uuid::nil(),
        task_id: uuid::Uuid::from_u128(11),
        task_revision: 2,
        policy: PolicyBinding {
            id: "booking-review".into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        purpose: "task-grant".into(),
        fields: vec!["reference".into()],
    };
    assert_eq!(
        provider.task_grant_context(&request).await,
        Err(ReviewContextError::Invalid)
    );
    let mut unknown = request;
    unknown.request_id = uuid::Uuid::from_u128(10);
    unknown.fields = vec!["unknownField".into()];
    assert_eq!(
        provider.task_grant_context(&unknown).await,
        Err(ReviewContextError::ContractChanged)
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}
fn identity(export: &BregContextExport) -> ReviewContextIdentity {
    ReviewContextIdentity {
        subject: SubjectBinding {
            source: "source".into(),
            subject_type: "proposal".into(),
            id: ID.into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        contract: export.contract.clone(),
    }
}
fn response(value: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header(
            "registry-engine-version",
            registry_platform_buildinfo::DISPLAY_VERSION,
        )
        .insert_header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .insert_header("cache-control", "no-store")
        .insert_header("vary", "authorization, accept")
        .set_body_json(value)
}
async fn mocks(server: &MockServer, profile: &str, bearer: &str, display: bool, revision: &str) {
    let suffix = if display {
        "review-context"
    } else {
        "review-status"
    };
    let operation = if display {
        "get-review-context"
    } else {
        "get-review-status"
    };
    Mock::given(method("GET")).and(path("/v1/registry")).and(query_param("accessProfile",profile)).and(header("authorization",format!("Bearer {bearer}"))).respond_with(response(json!({"metadataVersion":"2","id":"registry","version":"1","revision":revision,"recordTypes":[],"operations":[],"proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":[],"get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},"actions":[{"actionId":"correct-address","accessProfile":profile,"operations":[operation],"readableInputs":[]}]}}))).mount(server).await;
    let mut context = json!({"reference":"native-proposal", "contract":export().contract});
    if display {
        context["fields"] = json!({"reference":"REF-42"});
    }
    Mock::given(method("GET")).and(path(format!("/v1/proposals/{ID}/{suffix}"))).and(query_param("accessProfile",profile)).and(header("authorization",format!("Bearer {bearer}"))).respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,"submissionVersion":1,"revision":1,"effectDigest":DIGEST,"subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"context":context,"reviewable":true}))).mount(server).await;
}
fn provider(server: &MockServer, export: BregContextExport) -> BregContextProvider {
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(server.uri().parse().unwrap())
            .with_token_provider(Arc::new(StaticToken::new("status-bearer").unwrap())),
    )
    .unwrap();
    BregContextProvider::new("provider".into(), export, client, "status".into()).unwrap()
}
#[tokio::test]
async fn preflight_omits_answers_and_only_display_opts_in_under_the_same_human_bearer() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    for include_answers in [false, true] {
        let observed = provider
            .human_display(HumanDisplayRequest {
                identity: &identity,
                source_profile_id: "reviewer",
                credential: EphemeralCredential::new("human-bearer"),
                include_answers,
            })
            .await
            .unwrap();
        assert!(observed.answers.is_empty());
        assert_eq!(observed.fields["reference"], "REF-42");
    }
    let requests = server.received_requests().await.unwrap();
    let contexts: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/review-context"))
        .collect();
    assert_eq!(contexts.len(), 2);
    assert!(!contexts[0]
        .url
        .query_pairs()
        .any(|(key, _)| key == "include"));
    assert!(contexts[1]
        .url
        .query_pairs()
        .any(|(key, value)| key == "include" && value == "answers"));
    assert!(contexts
        .iter()
        .all(|r| r.headers["authorization"] == "Bearer human-bearer"));
}

#[tokio::test]
async fn human_display_uses_exact_caller_bearer_and_status_discloses_no_values() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    mocks(&server, "status", "status-bearer", false, DIGEST).await;
    let display = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await
        .unwrap();
    assert_eq!(
        display.display_reference.as_deref(),
        Some("native-proposal")
    );
    assert_eq!(display.identity, identity);
    let status = provider.service_status(&identity).await.unwrap();
    assert_eq!(status.identity, identity);
    assert!(status.reviewable);
    let requests = server.received_requests().await.unwrap();
    assert!(requests.iter().all(|r| r.method == "GET"));
    assert!(requests
        .iter()
        .all(|r| r.url.path() != format!("/v1/proposals/{ID}")));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().starts_with("/v1/proposals/"))
            .count(),
        2
    );
}
#[tokio::test]
async fn unrelated_registry_revision_change_preserves_the_exact_context_contract() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    mocks(
        &server,
        "reviewer",
        "human-bearer",
        true,
        &format!("sha256:{}", "b".repeat(64)),
    )
    .await;
    let display = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await
        .unwrap();
    assert_eq!(display.fields["reference"], json!("REF-42"));
    mocks(
        &server,
        "status",
        "status-bearer",
        false,
        &format!("sha256:{}", "c".repeat(64)),
    )
    .await;
    assert!(provider.service_status(&identity).await.unwrap().reviewable);
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}
#[tokio::test]
async fn native_provider_does_not_advertise_unminimized_service_fields() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    assert_eq!(
        provider.capabilities(),
        &[
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
            ReviewContextCapability::TaskGrantContext
        ]
    );
    let request = ServiceContextRequest {
        identity,
        request_id: uuid::Uuid::new_v4(),
        task_id: uuid::Uuid::new_v4(),
        task_revision: 1,
        policy: PolicyBinding {
            id: "policy".into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        purpose: "routing".into(),
        fields: vec!["region".into()],
    };
    assert_eq!(
        provider.routing_context(&request).await.unwrap_err(),
        ReviewContextError::Unsupported
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}
#[test]
fn changed_export_schema_bytes_cannot_reuse_the_contract_pin() {
    let mut export = export();
    export.schema_bytes.push(' ');
    assert_eq!(export.check(), Err(ReviewContextError::Invalid));
}
#[test]
fn canonical_vendored_schema_matches_the_native_producer_contract() {
    canonical_export().check().unwrap();
}

fn canonical_export() -> BregContextExport {
    let schema_bytes = include_str!(
        "../../../products/casework/examples/canonical-review/schemas/correct-address.schema.json"
    );
    let index: Value = serde_json::from_str(include_str!(
        "../../../products/breg/generated/facility/generated/review-context-schemas/index.json"
    ))
    .unwrap();
    let contract = &index["correct-address"];
    let schema: Value = serde_json::from_str(schema_bytes).unwrap();
    BregContextExport {
        api_version: DESCRIPTION_API_VERSION.into(),
        kind: DESCRIPTION_KIND.into(),
        source_namespace: "facility-registry".into(),
        action_id: "correct-address".into(),
        context_id: "facility-address-context".into(),
        contract: ReviewContextContract {
            id: contract["id"].as_str().unwrap().into(),
            revision: ContentDigest::parse(contract["revision"].as_str().unwrap()).unwrap(),
            schema_digest: ContentDigest::parse(contract["digest"].as_str().unwrap()).unwrap(),
        },
        schema,
        schema_bytes: schema_bytes.into(),
    }
}

#[tokio::test]
async fn canonical_document_fields_roundtrip_with_human_bearer_without_fetching_bytes() {
    for present in [false, true] {
        let server = MockServer::start().await;
        let export = canonical_export();
        let identity = ReviewContextIdentity {
            subject: SubjectBinding {
                source: export.source_namespace.clone(),
                subject_type: "proposal".into(),
                id: ID.into(),
                version: "1".into(),
                digest: ContentDigest::parse(DIGEST).unwrap(),
            },
            contract: export.contract.clone(),
        };
        let document = if present {
            json!({"type":"document","slotId":"supporting-document","sha256":"a".repeat(64),
            "contentType":"application/pdf","byteSize":123,
            "download":{"method":"GET","operation":"get-review-context","accessProfile":"proposal-reviewer",
                "path":format!("/v1/proposals/{ID}/attachments/supporting-document?submissionVersion=1&reviewContextField=supportingDocument&effectDigest={}&contextSchemaDigest={}",
                    DIGEST.replace(':', "%3A"), identity.contract.schema_digest.as_str().replace(':', "%3A"))}})
        } else {
            Value::Null
        };
        let fields = json!({"facilityId":ID,"currentAddressLine":"1 Main Road","changes":[],"supportingDocument":document});
        Mock::given(method("GET")).and(path("/v1/registry")).and(query_param("accessProfile", "proposal-reviewer"))
            .and(header("authorization", "Bearer human-bearer"))
            .respond_with(response(json!({"metadataVersion":"2","id":"facility-registry","version":"1","revision":DIGEST,"recordTypes":[],"operations":[],
                "proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":[],"get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},
                    "actions":[{"actionId":"correct-address","accessProfile":"proposal-reviewer","operations":["get-review-context"],"readableInputs":[]}]}}))).mount(&server).await;
        Mock::given(method("GET")).and(path(format!("/v1/proposals/{ID}/review-context"))).and(query_param("accessProfile", "proposal-reviewer"))
            .and(header("authorization", "Bearer human-bearer"))
            .respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,"submissionVersion":1,"revision":1,
                "effectDigest":DIGEST,"subject":{"source":identity.subject.source,"subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"reviewable":true,
                "context":{"reference":"native-proposal","contract":identity.contract,"fields":fields}}))).mount(&server).await;
        let provider = provider(&server, export);
        let displayed = provider
            .human_display(HumanDisplayRequest {
                include_answers: true,
                identity: &identity,
                source_profile_id: "proposal-reviewer",
                credential: EphemeralCredential::new("human-bearer"),
            })
            .await
            .unwrap();
        assert_eq!(displayed.fields["supportingDocument"], document);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests
            .iter()
            .all(|request| !request.url.path().contains("/attachments/")));
        assert!(requests
            .iter()
            .all(|request| request.headers.get("authorization").unwrap() == "Bearer human-bearer"));
    }
}

#[test]
fn canonical_review_project_compiles_both_context_modes() {
    let project = CaseworkProject::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/casework/examples/canonical-review/casework.yaml"
    ))
    .unwrap();
    assert!(project.compile_policy("facility-address-review").is_ok());
    assert!(project.compile_policy("decision").is_ok());
}

#[tokio::test]
async fn missing_or_changed_producer_contract_refuses_without_releasing_fields() {
    for member in [None, Some("id"), Some("revision"), Some("schemaDigest")] {
        let server = MockServer::start().await;
        let export = export();
        let identity = identity(&export);
        let mut contract = serde_json::to_value(&export.contract).unwrap();
        let provider = provider(&server, export);
        mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
        if let Some(member) = member {
            contract[member] = if member == "id" {
                json!("urn:registry:breg:review-context:source:correct-address:other-context")
            } else {
                json!(format!("sha256:{}", "b".repeat(64)))
            };
        }
        let mut context =
            json!({"reference":"native-proposal","fields":{"reference":"private-field-canary"}});
        if member.is_some() {
            context["contract"] = contract;
        }
        Mock::given(method("GET"))
            .and(path(format!("/v1/proposals/{ID}/review-context")))
            .respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,
                "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
                "subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},
                "context":context,"reviewable":true})))
            .with_priority(1)
            .mount(&server).await;
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            ReviewContextError::ContractChanged
        );
        assert!(server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method == "GET"));
    }
}

#[tokio::test]
async fn status_requires_exact_producer_contract_without_display_fields() {
    for member in [None, Some("id"), Some("revision"), Some("schemaDigest")] {
        let server = MockServer::start().await;
        let export = export();
        let identity = identity(&export);
        let mut contract = serde_json::to_value(&export.contract).unwrap();
        let provider = provider(&server, export);
        mocks(&server, "status", "status-bearer", false, DIGEST).await;
        if let Some(member) = member {
            contract[member] = if member == "id" {
                json!("urn:registry:breg:review-context:source:correct-address:other-context")
            } else {
                json!(format!("sha256:{}", "b".repeat(64)))
            };
        }
        let mut context = json!({"reference":"native-proposal"});
        if member.is_some() {
            context["contract"] = contract;
        }
        Mock::given(method("GET"))
            .and(path(format!("/v1/proposals/{ID}/review-status")))
            .respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,
                "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
                "subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},
                "context":context,"reviewable":true})))
            .with_priority(1).mount(&server).await;
        assert_eq!(
            provider.service_status(&identity).await.unwrap_err(),
            ReviewContextError::ContractChanged
        );
    }
}

#[test]
fn exported_source_action_and_context_are_covered_by_the_schema() {
    for member in ["sourceNamespace", "actionId", "contextId"] {
        let mut value = serde_json::to_value(export()).unwrap();
        value[member] = json!("changed");
        let export: BregContextExport = serde_json::from_value(value).unwrap();
        assert_eq!(export.check(), Err(ReviewContextError::Invalid), "{member}");
    }
    let mut value = serde_json::to_value(export()).unwrap();
    value["registryRevision"] = json!(DIGEST);
    assert!(serde_json::from_value::<BregContextExport>(value).is_err());
}

#[tokio::test]
async fn changed_request_source_type_or_contract_refuses_before_source_io() {
    for member in ["source", "subjectType", "contract"] {
        let server = MockServer::start().await;
        let export = export();
        let mut identity = identity(&export);
        match member {
            "source" => identity.subject.source = "other-source".into(),
            "subjectType" => identity.subject.subject_type = "record".into(),
            _ => identity.contract.id = "urn:other-context".into(),
        }
        let provider = provider(&server, export);
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            ReviewContextError::ContractChanged,
            "{member}",
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn changed_observed_action_or_subject_refuses_the_exact_binding() {
    for member in [
        "source",
        "version",
        "digest",
        "id",
        "subjectType",
        "actionId",
    ] {
        let server = MockServer::start().await;
        let export = export();
        let identity = identity(&export);
        let provider = provider(&server, export);
        mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
        let mut document = json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,
            "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
            "subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},
            "context":{"reference":"native-proposal","contract":identity.contract,"fields":{"reference":"private-field-canary"}},
            "reviewable":true});
        match member {
            "source" => document["subject"]["source"] = json!("other-source"),
            "id" => document["subject"]["id"] = json!("00000000-0000-4000-8000-000000000002"),
            "subjectType" => document["subject"]["subjectType"] = json!("record"),
            "actionId" => document["actionId"] = json!("other-action"),
            "version" => {
                document["subject"]["version"] = json!("2");
                document["submissionVersion"] = json!(2);
            }
            _ => {
                let digest = format!("sha256:{}", "b".repeat(64));
                document["subject"]["digest"] = json!(digest);
                document["effectDigest"] = json!(digest);
            }
        }
        Mock::given(method("GET"))
            .and(path(format!("/v1/proposals/{ID}/review-context")))
            .respond_with(response(document))
            .with_priority(1)
            .mount(&server)
            .await;
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            if matches!(member, "id" | "subjectType" | "actionId") {
                ReviewContextError::ContractChanged
            } else {
                ReviewContextError::BindingMoved
            },
            "{member}"
        );
    }
}

#[tokio::test]
async fn current_metadata_must_advertise_the_exact_profile_action_and_purpose() {
    for member in ["accessProfile", "actionId", "operations"] {
        let server = MockServer::start().await;
        let export = export();
        let identity = identity(&export);
        let provider = provider(&server, export);
        mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
        let mut action = json!({"actionId":"correct-address","accessProfile":"reviewer","operations":["get-review-context"],"readableInputs":[]});
        action[member] = if member == "operations" {
            json!(["get-review-status"])
        } else {
            json!("other")
        };
        Mock::given(method("GET")).and(path("/v1/registry"))
            .respond_with(response(json!({"metadataVersion":"2","id":"registry","version":"1","revision":DIGEST,
                "recordTypes":[],"operations":[],"proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":[],
                "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},"actions":[action]}})))
            .with_priority(1).mount(&server).await;
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            ReviewContextError::Concealed,
            "{member}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn current_row_disclosure_refusal_never_falls_back_to_service_credentials() {
    for status in [403, 404] {
        let server = MockServer::start().await;
        let export = export();
        let identity = identity(&export);
        let provider = provider(&server, export);
        mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
        // The native concealed response and a bounded future refusal both use
        // BReg's published Problem namespace, as its client requires.
        let (code, title, detail) = if status == 404 {
            (
                "resource.not-found",
                "Not Found",
                "The requested resource was not found.",
            )
        } else {
            (
                "disclosure.refused",
                "Disclosure refused",
                "Current disclosure refused.",
            )
        };
        Mock::given(method("GET"))
            .and(path(format!("/v1/proposals/{ID}/review-context")))
            .respond_with(ResponseTemplate::new(status)
                .insert_header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .insert_header("cache-control", "no-store")
                .set_body_raw(serde_json::to_vec(&json!({"type":format!("https://id.registrystack.org/problems/registry-breg/{}", code.replace('.', "/")),
                    "title":title,"status":status,"detail":detail,
                    "code":code,"traceId":"4bf92f3577b34da6a3ce929d0e0e4736"})).unwrap(), "application/problem+json"))
            .with_priority(1).mount(&server).await;
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            ReviewContextError::Concealed
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert_eq!(
                request.headers.get("authorization").unwrap(),
                "Bearer human-bearer"
            );
            assert!(request
                .url
                .query_pairs()
                .any(|(key, value)| key == "accessProfile" && value == "reviewer"));
        }
    }
}

#[tokio::test]
async fn display_fields_must_match_the_exported_schema() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/proposals/{ID}/review-context")))
        .respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,
            "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
            "subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},
            "context":{"reference":"native-proposal","contract":identity.contract,"fields":{"reference":42}},
            "reviewable":true})))
        .with_priority(1).mount(&server).await;
    assert_eq!(
        provider
            .human_display(HumanDisplayRequest {
                include_answers: true,
                identity: &identity,
                source_profile_id: "reviewer",
                credential: EphemeralCredential::new("human-bearer"),
            })
            .await
            .unwrap_err(),
        ReviewContextError::Invalid
    );
}

#[path = "support/peer_version.rs"]
mod peer_version;

async fn projection_warning_run(
    readable_context_fields: &[&str],
    review_policy_ids: &[&str],
) -> (Vec<usize>, Vec<usize>, Vec<Value>) {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let profile = "profile-canary";
    let token = "token-canary";
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(server.uri().parse().unwrap())
            .with_token_provider(Arc::new(StaticToken::new("status-bearer").unwrap())),
    )
    .unwrap();
    let mut provider = BregContextProvider::new(
        "provider-canary".into(),
        export.clone(),
        client,
        "status".into(),
    )
    .unwrap();
    if !review_policy_ids.is_empty() {
        provider = provider.with_review_policy_ids(
            review_policy_ids
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
        );
    }
    Mock::given(method("GET"))
        .and(path("/v1/registry"))
        .and(query_param("accessProfile", profile))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(response(json!({
            "metadataVersion":"2","id":"registry","version":"1","revision":DIGEST,
            "recordTypes":[],"operations":[],"proposals":{
                "method":"GET","path":"/v1/proposals","accessProfiles":[],
                "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},
                "actions":[{
                    "actionId":"correct-address","accessProfile":profile,
                    "operations":["get-review-context"],"readableInputs":[],
                    "readableContextFields":readable_context_fields
                }]
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/proposals/review-context"))
        .and(query_param("accessProfile", profile))
        .and(header("authorization", format!("Bearer {token}")))
        .respond_with(response(json!({"items":[{
            "id":identity.subject.id,"status":"visible","context":{
                "id":identity.subject.id,"actionId":"correct-address","actionRevision":DIGEST,
                "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
                "subject":{"source":"source","subjectType":"proposal","id":identity.subject.id,
                    "version":"1","digest":DIGEST},
                "context":{"reference":"native-proposal","contract":identity.contract.clone(),
                    "fields":{"reference":"applicant-canary"}},
                "reviewable":true
            }
        }]})))
        .mount(&server)
        .await;

    let writer = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(writer.clone())
        .finish();
    let dispatch = tracing::Dispatch::new(subscriber);
    let mut request_counts = Vec::new();
    let mut log_counts = Vec::new();
    async {
        let empty = provider
            .human_display_batch(&[], profile, EphemeralCredential::new(token))
            .await;
        assert!(empty.is_empty());
        request_counts.push(server.received_requests().await.unwrap().len());
        log_counts.push(writer.lines().len());
        for _ in 0..3 {
            let observations = provider
                .human_display_batch(
                    std::slice::from_ref(&identity),
                    profile,
                    EphemeralCredential::new(token),
                )
                .await;
            assert_eq!(observations.len(), 1);
            assert_eq!(
                observations[0].as_ref().unwrap().fields["reference"],
                "applicant-canary"
            );
            request_counts.push(server.received_requests().await.unwrap().len());
            log_counts.push(writer.lines().len());
        }
    }
    .with_subscriber(dispatch)
    .await;
    (request_counts, log_counts, writer.lines())
}

#[tokio::test]
async fn display_projection_mismatch_without_review_policies_keeps_reads_silent() {
    let (requests, log_counts, logs) = projection_warning_run(&[], &[]).await;
    assert_eq!(requests, vec![0, 2, 4, 6]);
    assert_eq!(log_counts, vec![0, 0, 0, 0]);
    assert!(logs.is_empty());
}

#[tokio::test]
async fn display_projection_mismatch_warns_once_without_changing_reads_or_disclosure() {
    let policies = ["address-review", "address-appeal"];
    let (matching_requests, matching_log_counts, matching_logs) =
        projection_warning_run(&["reference"], &policies).await;
    let (mismatch_requests, mismatch_log_counts, mismatch_logs) =
        projection_warning_run(&[], &policies).await;
    let (recreated_requests, recreated_log_counts, recreated_logs) =
        projection_warning_run(&[], &policies).await;

    assert_eq!(matching_requests, vec![0, 2, 4, 6]);
    assert_eq!(mismatch_requests, matching_requests);
    assert_eq!(recreated_requests, matching_requests);
    assert_eq!(matching_log_counts, vec![0, 0, 0, 0]);
    assert_eq!(mismatch_log_counts, vec![0, 2, 2, 2]);
    assert_eq!(recreated_log_counts, vec![0, 0, 0, 0]);
    assert!(matching_logs.is_empty());
    assert!(recreated_logs.is_empty());
    assert_eq!(mismatch_logs.len(), 2);
    for (log, policy) in mismatch_logs.iter().zip(policies) {
        assert_eq!(log["level"], "WARN");
        assert_eq!(
            log["fields"],
            json!({
                "message":"A source profile cannot supply all required display fields. Compare the paired display schema with the Action's readableContextFields.",
                "source_projection_mismatch":true,
                "review_policy":policy,
                "access_profile":"profile-canary",
                "action":"correct-address",
                "missing_fields":"reference"
            })
        );
    }
    let serialized = serde_json::to_string(&mismatch_logs).unwrap();
    for canary in ["applicant-canary", ID, "provider-canary", "token-canary"] {
        assert!(!serialized.contains(canary), "log leaked {canary}");
    }
}

#[tokio::test]
async fn batch_reuses_caller_metadata_but_rechecks_each_subject_and_each_invocation() {
    let server = MockServer::start().await;
    let export = export();
    let first = identity(&export);
    let mut second = first.clone();
    second.subject.id = "00000000-0000-4000-8000-000000000002".into();
    let provider = provider(&server, export);
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    let items = [&first, &second].into_iter().map(|identity| json!({
        "id":identity.subject.id,"status":"visible","context":{
            "id":identity.subject.id,"actionId":"correct-address","actionRevision":DIGEST,
            "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
            "subject":{"source":"source","subjectType":"proposal","id":identity.subject.id,"version":"1","digest":DIGEST},
            "context":{"reference":"native-proposal","contract":identity.contract,"fields":{"reference":"REF-42"}},
            "reviewable":true
        }
    })).collect::<Vec<_>>();
    Mock::given(method("GET"))
        .and(path("/v1/proposals/review-context"))
        .and(query_param("accessProfile", "reviewer"))
        .and(query_param(
            "ids",
            format!("{},{}", first.subject.id, second.subject.id),
        ))
        .and(header("authorization", "Bearer human-bearer"))
        .respond_with(response(json!({"items":items})))
        .mount(&server)
        .await;
    for _ in 0..2 {
        let observations = provider
            .human_display_batch(
                &[first.clone(), second.clone()],
                "reviewer",
                EphemeralCredential::new("human-bearer"),
            )
            .await;
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].as_ref().unwrap().identity, first);
        assert_eq!(observations[1].as_ref().unwrap().identity, second);
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/v1/registry")
            .count(),
        2,
        "one caller-visible metadata read per batch, refreshed for every invocation"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().starts_with("/v1/proposals/"))
            .count(),
        2,
        "one bounded subject exchange per invocation, not one per identity"
    );
    assert!(requests
        .iter()
        .all(|r| r.headers.get("authorization").unwrap() == "Bearer human-bearer"));
}

#[tokio::test]
async fn the_groups_of_one_page_share_its_metadata_and_never_its_caller() {
    let server = MockServer::start().await;
    let export = export();
    let identities = (1..=4)
        .map(|index| {
            let mut identity = identity(&export);
            identity.subject.id = format!("00000000-0000-4000-8000-00000000000{index}");
            identity
        })
        .collect::<Vec<_>>();
    let provider = Arc::new(provider(&server, export));
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    for group in identities.chunks(2) {
        let ids = group
            .iter()
            .map(|identity| identity.subject.id.as_str())
            .collect::<Vec<_>>();
        let items = ids
            .iter()
            .map(|id| json!({"id": id, "status": "concealed"}))
            .collect::<Vec<_>>();
        Mock::given(method("GET"))
            .and(path("/v1/proposals/review-context"))
            .and(query_param("ids", ids.join(",")))
            .and(header("authorization", "Bearer human-bearer"))
            .respond_with(response(json!({ "items": items })))
            .mount(&server)
            .await;
    }
    let count = |requests: &[wiremock::Request], path: &str| {
        requests.iter().filter(|r| r.url.path() == path).count()
    };
    for pages in 1..=2 {
        let page = Arc::clone(&provider).for_display_page().unwrap();
        let read = |group| {
            page.human_display_batch(group, "reviewer", EphemeralCredential::new("human-bearer"))
        };
        let (first, second) = tokio::join!(read(&identities[..2]), read(&identities[2..]));
        for value in first.iter().chain(&second) {
            assert_eq!(value, &Err(ReviewContextError::Concealed));
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(count(&requests, "/v1/registry"), pages);
        assert_eq!(
            count(&requests, "/v1/proposals/review-context"),
            2 * pages,
            "every group is read under current authority"
        );
        for (profile, bearer) in [("reviewer", "other-bearer"), ("other", "human-bearer")] {
            let refused = page
                .human_display_batch(&identities[..2], profile, EphemeralCredential::new(bearer))
                .await;
            assert_eq!(refused, vec![Err(ReviewContextError::Denied); 2]);
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            requests.len(),
            "another caller reads nothing through this page"
        );
    }
}

#[tokio::test]
async fn batch_refuses_substitution_and_preserves_per_item_concealment() {
    for case in [
        "concealed",
        "short",
        "reordered",
        "wrong-action",
        "wrong-subject",
        "unknown-status",
        "malformed-known-member",
        "extra-member",
    ] {
        let server = MockServer::start().await;
        let export = export();
        let first = identity(&export);
        let mut second = first.clone();
        second.subject.id = "00000000-0000-4000-8000-000000000002".into();
        let provider = provider(&server, export);
        mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
        let mut items = [&first, &second].into_iter().map(|identity| json!({
            "id":identity.subject.id,"status":"visible","context":{
                "id":identity.subject.id,"actionId":"correct-address","actionRevision":DIGEST,
                "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
                "subject":{"source":"source","subjectType":"proposal","id":identity.subject.id,"version":"1","digest":DIGEST},
                "context":{"reference":"native-proposal","contract":identity.contract,"fields":{"reference":"REF-42"}},
                "reviewable":true
            }
        })).collect::<Vec<_>>();
        match case {
            "concealed" => items[0] = json!({"id":first.subject.id,"status":"concealed"}),
            "short" => {
                items.pop();
            }
            "reordered" => items.swap(0, 1),
            "wrong-action" => items[0]["context"]["actionId"] = json!("other-action"),
            "wrong-subject" => {
                items[0]["context"]["subject"]["version"] = json!("2");
                items[0]["context"]["submissionVersion"] = json!(2);
            }
            "unknown-status" => items[0]["status"] = json!("future"),
            "malformed-known-member" => items[0]["context"]["reviewable"] = json!("true"),
            "extra-member" => items[0]["private-canary"] = json!(true),
            _ => unreachable!(),
        }
        Mock::given(method("GET"))
            .and(path("/v1/proposals/review-context"))
            .and(query_param("accessProfile", "reviewer"))
            .and(header("authorization", "Bearer human-bearer"))
            .respond_with(response(json!({"items":items})))
            .mount(&server)
            .await;
        let values = provider
            .human_display_batch(
                &[first.clone(), second.clone()],
                "reviewer",
                EphemeralCredential::new("human-bearer"),
            )
            .await;
        assert_eq!(values.len(), 2);
        match case {
            "concealed" => {
                assert_eq!(values[0], Err(ReviewContextError::Concealed));
                assert!(values[1].is_ok());
            }
            "wrong-subject" => {
                assert_eq!(values[0], Err(ReviewContextError::BindingMoved));
                assert!(values[1].is_ok());
            }
            "extra-member" => {
                for (value, identity) in values.iter().zip([first, second]) {
                    let display = value.as_ref().unwrap();
                    assert_eq!(display.identity, identity);
                    assert_eq!(
                        serde_json::to_value(&display.fields).unwrap(),
                        json!({"reference": "REF-42"})
                    );
                }
            }
            _ => assert!(
                values
                    .iter()
                    .all(|value| matches!(value, Err(ReviewContextError::ContractChanged))),
                "{case}"
            ),
        }
    }
}

#[tokio::test]
async fn intrinsic_answers_are_validated_and_transported_beside_authored_fields_under_the_human_bearer(
) {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone());
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    let ask = uuid::Uuid::from_u128(7);
    let file = uuid::Uuid::from_u128(8);
    let download=format!("/v1/proposals/{ID}/additions/{file}?submissionVersion=1&reviewAskId={ask}&effectDigest={}&contextSchemaDigest={}",DIGEST.replace(':',"%3A"),export.contract.schema_digest.as_str().replace(':',"%3A"));
    let answer = json!({"text":"source answer stays live","documents":[{"id":file,"sha256":"b".repeat(64),"contentType":"text/plain","byteSize":5,"verificationStatus":"approved","download":{"method":"GET","operation":"get-review-context","accessProfile":"reviewer","path":download}}],"answeredAt":"2026-11-27T01:00:00Z"});
    Mock::given(method("GET")).and(path(format!("/v1/proposals/{ID}/review-context"))).and(query_param("accessProfile","reviewer")).and(header("authorization","Bearer human-bearer")).respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,"submissionVersion":1,"revision":2,"effectDigest":DIGEST,"authority":"provider","policy":{"id":"check","version":"1","digest":DIGEST},"subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"context":{"reference":"native-proposal","contract":export.contract,"fields":{"reference":"REF-42"},"asks":[{"id":ask,"text":"Why?","wants":[{"kind":"answer"}],"askedAt":"2026-11-27T00:00:00Z","state":"answered","answer":answer}]},"reviewable":true}))).with_priority(1).mount(&server).await;
    let display = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await
        .expect("closed authored schema does not consume intrinsic answers");
    let unsolicited = provider
        .human_display(HumanDisplayRequest {
            include_answers: false,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await;
    assert!(
        unsolicited.is_err(),
        "a preflight response must not smuggle unsolicited answers through the client"
    );
    assert_eq!(
        display.fields,
        std::collections::BTreeMap::from([("reference".into(), json!("REF-42"))])
    );
    assert_eq!(display.answers.len(), 1);
    assert_eq!(
        serde_json::to_value(&display.answers[&ask]).unwrap(),
        answer
    );
    assert!(server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.headers.get("authorization").unwrap() == "Bearer human-bearer"));
}

#[tokio::test]
async fn human_reads_forward_only_source_token_with_scalar_breg_audience_single_and_batch() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    fn compact_jwt(claims: Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"at+jwt"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let sig = URL_SAFE_NO_PAD.encode(b"synthetic-signature");
        format!("{header}.{payload}.{sig}")
    }
    fn decoded_aud(header: &str) -> Value {
        let token = header.strip_prefix("Bearer ").expect("bearer header");
        let payload = token.split('.').nth(1).expect("jwt payload");
        let bytes = URL_SAFE_NO_PAD.decode(payload).unwrap();
        let claims: Value = serde_json::from_slice(&bytes).unwrap();
        claims["aud"].clone()
    }

    let breg_aud = "urn:test:breg-source";
    let casework_aud = "urn:test:casework";
    let source_token = compact_jwt(json!({
        "iss": "https://idp.example.test",
        "sub": "reviewer-1",
        "aud": breg_aud,
        "registry_actor_kind": "human"
    }));
    let casework_token = compact_jwt(json!({
        "iss": "https://idp.example.test",
        "sub": "reviewer-1",
        "aud": casework_aud,
        "registry_actor_kind": "human"
    }));
    assert_ne!(source_token, casework_token);

    let server = MockServer::start().await;
    let export = export();
    let first = identity(&export);
    let mut second = first.clone();
    second.subject.id = "00000000-0000-4000-8000-000000000002".into();
    let provider = provider(&server, export.clone());

    // Empty credential must be refused before any I/O.
    assert_eq!(
        provider
            .human_display(HumanDisplayRequest {
                include_answers: false,
                identity: &first,
                source_profile_id: "reviewer",
                credential: EphemeralCredential::new(""),
            })
            .await
            .unwrap_err(),
        ReviewContextError::Denied
    );
    assert!(server.received_requests().await.unwrap().is_empty());

    let ask = uuid::Uuid::from_u128(9);
    let answer =
        json!({"text":"Applicant live answer","documents":[],"answeredAt":"2026-11-27T01:00:00Z"});
    mocks(&server, "reviewer", &source_token, true, DIGEST).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/proposals/{ID}/review-context")))
        .and(query_param("accessProfile", "reviewer"))
        .and(query_param("include", "answers"))
        .and(header("authorization", format!("Bearer {source_token}")))
        .respond_with(response(json!({
            "id": ID, "actionId": "correct-address", "actionRevision": DIGEST,
            "submissionVersion": 1, "revision": 2, "effectDigest": DIGEST,
            "authority": "provider", "policy": {"id": "check", "version": "1", "digest": DIGEST},
            "subject": {"source": "source", "subjectType": "proposal", "id": ID, "version": "1", "digest": DIGEST},
            "context": {
                "reference": "native-proposal",
                "contract": export.contract,
                "fields": {"reference": "REF-42"},
                "asks": [{"id": ask, "text": "Clarify?", "wants": [{"kind": "answer"}], "askedAt": "2026-11-27T00:00:00Z", "state": "answered", "answer": answer}]
            },
            "reviewable": true
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let items = [&first, &second]
        .into_iter()
        .map(|id| {
            json!({
                "id": id.subject.id, "status": "visible", "context": {
                    "id": id.subject.id, "actionId": "correct-address", "actionRevision": DIGEST,
                    "submissionVersion": 1, "revision": 1, "effectDigest": DIGEST,
                    "authority": "provider", "policy": {"id": "check", "version": "1", "digest": DIGEST},
                    "subject": {"source": "source", "subjectType": "proposal", "id": id.subject.id, "version": "1", "digest": DIGEST},
                    "context": {"reference": "native-proposal", "contract": id.contract, "fields": {"reference": "REF-42"}},
                    "reviewable": true
                }
            })
        })
        .collect::<Vec<_>>();
    Mock::given(method("GET"))
        .and(path("/v1/proposals/review-context"))
        .and(query_param("accessProfile", "reviewer"))
        .and(query_param(
            "ids",
            format!("{},{}", first.subject.id, second.subject.id),
        ))
        .and(header("authorization", format!("Bearer {source_token}")))
        .respond_with(response(json!({"items": items})))
        .mount(&server)
        .await;

    let preflight = provider
        .human_display(HumanDisplayRequest {
            include_answers: false,
            identity: &first,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new(&source_token),
        })
        .await
        .unwrap();
    assert_eq!(preflight.fields["reference"], json!("REF-42"));
    assert!(preflight.answers.is_empty());

    let display = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &first,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new(&source_token),
        })
        .await
        .unwrap();
    assert_eq!(display.fields["reference"], json!("REF-42"));
    assert_eq!(
        serde_json::to_value(&display.answers[&ask]).unwrap(),
        answer
    );

    let batch = provider
        .human_display_batch(
            &[first.clone(), second.clone()],
            "reviewer",
            EphemeralCredential::new(&source_token),
        )
        .await;
    assert_eq!(batch.len(), 2);
    assert!(batch.iter().all(Result::is_ok));

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        6,
        "3 binding reads + 2 single reads + 1 batch read"
    );
    for req in &requests {
        let auth = req.headers.get("authorization").unwrap().to_str().unwrap();
        assert_eq!(auth, format!("Bearer {source_token}"));
        assert_eq!(decoded_aud(auth), json!(breg_aud));
        assert!(!auth.contains(&casework_token));
        assert_ne!(auth, "Bearer status-bearer");
    }
}

/// The message thread lives in BReg. The displayed task context asks for it
/// beside the answers, under the reviewer's own bearer, and passes it
/// through with its links; preflight reads never ask for it.
#[tokio::test]
async fn display_passes_the_live_message_thread_through_and_preflight_never_requests_it() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone());
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    let messages = json!({
        "count": 1,
        "unread": 1,
        "lastSentAt": "2026-12-01T10:00:00.000000Z",
        "items": [{"id": uuid::Uuid::from_u128(9), "from": "party", "partyRole": "owner", "mine": false,
            "sentAt": "2026-12-01T10:00:00.000000Z", "text": "<b>Is a scan enough?</b>"}],
        "links": {
            "message": {"method": "POST", "path": format!("/v1/proposals/{ID}/messages"),
                "operation": "message", "accessProfile": "reviewer", "availability":{"available":true,"observedRevision":2}, "ifMatch": "\"breg-proposal-2\""},
            "markRead": {"method": "POST", "path": format!("/v1/proposals/{ID}/messages/read"),
                "operation": "message", "accessProfile": "reviewer", "availability":{"available":true,"observedRevision":2}},
            "list": {"method": "GET", "path": format!("/v1/proposals/{ID}/messages"),
                "operation": "message", "accessProfile": "reviewer", "availability":{"available":true,"observedRevision":2}}
        }
    });
    Mock::given(method("GET")).and(path(format!("/v1/proposals/{ID}/review-context"))).and(query_param("accessProfile","reviewer")).and(|request: &wiremock::Request| request.url.query_pairs().any(|(key, value)| key == "include" && value.split(',').any(|item| item == "messages"))).and(header("authorization","Bearer human-bearer")).respond_with(response(json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,"submissionVersion":1,"revision":2,"effectDigest":DIGEST,"subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},"context":{"reference":"native-proposal","contract":export.contract,"fields":{"reference":"REF-42"},"messages":messages},"reviewable":true}))).with_priority(1).mount(&server).await;

    let preflight = provider
        .human_display(HumanDisplayRequest {
            include_answers: false,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await;
    let display = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await;

    let requests = server.received_requests().await.unwrap();
    let includes = |request: &wiremock::Request| {
        request
            .url
            .query_pairs()
            .filter(|(key, _)| key == "include")
            .flat_map(|(_, value)| value.split(',').map(str::to_owned).collect::<Vec<_>>())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let contexts: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/review-context"))
        .collect();
    assert_eq!(contexts.len(), 2);
    assert!(
        includes(contexts[0]).is_empty(),
        "preflight asked for {}",
        contexts[0].url
    );
    assert_eq!(
        includes(contexts[1]),
        ["answers", "messages"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        "the displayed context must ask for the thread beside the answers: {}",
        contexts[1].url
    );
    assert!(requests
        .iter()
        .all(|request| request.headers.get("authorization").unwrap() == "Bearer human-bearer"));

    preflight.expect("preflight reads the context without the thread");
    let display = display.expect("the displayed context carries the live thread");
    let observed = serde_json::to_value(&display).unwrap();
    assert_eq!(
        observed["messages"], messages,
        "the thread passes through unchanged, links included"
    );
    assert_eq!(observed["fields"], json!({"reference":"REF-42"}));
}

#[tokio::test]
async fn inbox_count_uses_office_thread_authority_from_the_admitted_batch_read() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone());
    let cases = [
        ("office-bearer", json!(null), json!("official"), Some(2)),
        ("owner-bearer", json!("owner"), json!("party"), None),
        // Permissions may change between metadata and the Proposal read.
        ("cutover-to-party", json!(null), json!("party"), None),
        (
            "cutover-to-office",
            json!("owner"),
            json!("official"),
            Some(2),
        ),
        ("legacy-bearer", json!(null), json!(null), None),
    ];
    for (bearer, metadata_party, reader_side, expected) in cases {
        let mut action = json!({
            "actionId": "correct-address", "accessProfile": "reviewer",
            "operations": ["get-review-context", "message"], "readableInputs": []
        });
        if !metadata_party.is_null() {
            action["party"] = metadata_party;
        }
        let mut messages = json!({"count": 4, "unread": 2});
        if !reader_side.is_null() {
            messages["readerSide"] = reader_side;
        }
        let auth = format!("Bearer {bearer}");
        Mock::given(method("GET"))
            .and(path("/v1/registry"))
            .and(query_param("accessProfile", "reviewer"))
            .and(header("authorization", auth.as_str()))
            .respond_with(response(json!({
                "metadataVersion": "2", "id": "registry", "version": "1", "revision": DIGEST,
                "recordTypes": [], "operations": [],
                "proposals": {"method": "GET", "path": "/v1/proposals", "accessProfiles": [],
                    "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": []},
                    "actions": [action]}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/proposals/review-context"))
            .and(query_param("accessProfile", "reviewer"))
            .and(query_param("ids", ID))
            .and(header("authorization", auth.as_str()))
            .respond_with(response(json!({"items": [{
                "id": ID, "status": "visible", "context": {
                    "id": ID, "actionId": "correct-address", "actionRevision": DIGEST,
                    "submissionVersion": 1, "revision": 1, "effectDigest": DIGEST,
                    "subject": {"source": "source", "subjectType": "proposal", "id": ID,
                        "version": "1", "digest": DIGEST},
                    "context": {"reference": "native-proposal", "contract": export.contract,
                        "fields": {"reference": "REF-42"}, "messages": messages},
                    "reviewable": true
                }
            }]})))
            .expect(1)
            .mount(&server)
            .await;

        let mut batch = provider
            .human_display_batch(
                std::slice::from_ref(&identity),
                "reviewer",
                EphemeralCredential::new(bearer),
            )
            .await;
        let observation = serde_json::to_value(batch.pop().unwrap().unwrap()).unwrap();
        assert_eq!(
            observation
                .get("officeUnreadMessages")
                .and_then(Value::as_u64),
            expected,
            "{bearer}"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 10);
}

async fn assert_review_read_failures(
    reply: ResponseTemplate,
    display_error: ReviewContextError,
    status_error: ReviewContextError,
) {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(server.uri().parse().unwrap())
            .with_attempt_timeout(std::time::Duration::from_secs(1))
            .with_token_provider(Arc::new(StaticToken::new("status-bearer").unwrap())),
    )
    .unwrap();
    let provider =
        BregContextProvider::new("provider".into(), export, client, "status".into()).unwrap();
    mocks(&server, "reviewer", "human-bearer", true, DIGEST).await;
    mocks(&server, "status", "status-bearer", false, DIGEST).await;
    for route in [
        format!("/v1/proposals/{ID}/review-context"),
        "/v1/proposals/review-context".to_owned(),
        format!("/v1/proposals/{ID}/review-status"),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(reply.clone())
            .with_priority(1)
            .mount(&server)
            .await;
    }
    for include_answers in [false, true] {
        assert_eq!(
            provider
                .human_display(HumanDisplayRequest {
                    include_answers,
                    identity: &identity,
                    source_profile_id: "reviewer",
                    credential: EphemeralCredential::new("human-bearer"),
                })
                .await
                .unwrap_err(),
            display_error,
            "scalar display with include_answers={include_answers}",
        );
    }
    assert_eq!(
        provider.service_status(&identity).await.unwrap_err(),
        status_error,
        "scalar service status",
    );
    assert_eq!(
        provider
            .human_display_batch(
                &[identity],
                "reviewer",
                EphemeralCredential::new("human-bearer"),
            )
            .await,
        vec![Err(display_error)],
        "batch display",
    );
}

#[tokio::test]
async fn review_reads_preserve_raw_wire_failure_classification() {
    for (body, media) in [
        ("{", "application/json"),
        (r#"{"items":[],"items":[]}"#, "application/json"),
        ("{}", "text/plain"),
    ] {
        assert_review_read_failures(
            response(json!({})).set_body_raw(body, media),
            ReviewContextError::Invalid,
            ReviewContextError::Invalid,
        )
        .await;
    }
}

#[tokio::test]
async fn review_reads_preserve_typed_contract_failure_classification() {
    assert_review_read_failures(
        response(json!({"reviewable":"yes","items":[{"id":ID,"status":"unknown"}]})),
        ReviewContextError::ContractChanged,
        ReviewContextError::Invalid,
    )
    .await;
}

#[tokio::test]
async fn review_reads_preserve_transport_failure_classification() {
    assert_review_read_failures(
        response(json!({})).set_delay(std::time::Duration::from_secs(3)),
        ReviewContextError::Unavailable,
        ReviewContextError::Unavailable,
    )
    .await;
}

#[tokio::test]
async fn service_status_reuses_service_binding_and_invalidates_on_error() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    mocks(&server, "status", "status-bearer", false, DIGEST).await;

    assert!(provider.service_status(&identity).await.unwrap().reviewable);
    assert!(provider.service_status(&identity).await.unwrap().reviewable);

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/registry")
            .count(),
        1,
        "repeated service_status calls should reuse the cached service binding"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == format!("/v1/proposals/{ID}/review-status"))
            .count(),
        2
    );

    // An error on a cached-binding read must evict the cached binding so the
    // next call reads `/v1/registry` again.
    Mock::given(method("GET"))
        .and(path(format!("/v1/proposals/{ID}/review-status")))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .insert_header("cache-control", "no-store")
                .set_body_raw(
                    serde_json::to_vec(&json!({
                        "type": "https://id.registrystack.org/problems/registry-breg/service/unavailable",
                        "title": "Unavailable",
                        "status": 503,
                        "detail": "Unavailable",
                        "code": "service.unavailable",
                        "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
                    }))
                    .unwrap(),
                    "application/problem+json",
                ),
        )
        .with_priority(1)
        .mount(&server)
        .await;

    assert_eq!(
        provider.service_status(&identity).await.unwrap_err(),
        ReviewContextError::Unavailable
    );

    Mock::given(method("GET"))
        .and(path("/v1/registry"))
        .and(query_param("accessProfile", "status"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("registry-engine-version", "999.0.0")
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .insert_header("cache-control", "no-store")
                .insert_header("vary", "authorization, accept")
                .set_body_json(json!({})),
        )
        .with_priority(1)
        .mount(&server)
        .await;

    assert_eq!(
        provider.service_status(&identity).await.unwrap_err(),
        ReviewContextError::VersionMismatch
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.url.path() == "/v1/registry")
            .count(),
        2
    );
}

#[tokio::test]
async fn task_grant_context_reuses_service_binding_across_calls() {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone())
        .with_task_grant_profile("task-context".into())
        .unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/registry"))
        .and(query_param("accessProfile", "task-context"))
        .and(header("authorization", "Bearer status-bearer"))
        .respond_with(response(json!({
            "metadataVersion": "2", "id": "registry", "version": "1", "revision": DIGEST,
            "recordTypes": [], "operations": [],
            "proposals": {
                "method": "GET", "path": "/v1/proposals", "accessProfiles": [],
                "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": []},
                "actions": [{
                    "actionId": "correct-address", "accessProfile": "task-context",
                    "operations": ["get-task-grant-context"], "readableInputs": [],
                    "readableContextFields": ["reference"]
                }]
            }
        })))
        .mount(&server)
        .await;
    let request = ServiceContextRequest {
        identity: identity.clone(),
        request_id: uuid::Uuid::from_u128(10),
        task_id: uuid::Uuid::from_u128(11),
        task_revision: 2,
        policy: PolicyBinding {
            id: "booking-review".into(),
            version: "1".into(),
            digest: ContentDigest::parse(DIGEST).unwrap(),
        },
        purpose: "task-grant".into(),
        fields: vec!["reference".into()],
    };
    let wire_request = json!({
        "expected": {
            "actionId": "correct-address",
            "subject": {"source": "source", "subjectType": "proposal", "id": ID, "version": "1", "digest": DIGEST},
            "contract": export.contract
        },
        "requestId": request.request_id, "taskId": request.task_id, "taskRevision": 2,
        "policy": request.policy, "purpose": "task-grant", "fields": ["reference"]
    });
    Mock::given(method("POST"))
        .and(path(format!("/v1/proposals/{ID}/task-grant-context")))
        .and(query_param("accessProfile", "task-context"))
        .and(header("authorization", "Bearer status-bearer"))
        .and(body_json(wire_request.clone()))
        .respond_with(response(json!({
            "request": wire_request,
            "proposal": {
                "id": ID, "actionId": "correct-address", "actionRevision": DIGEST,
                "submissionVersion": 1, "revision": 1, "effectDigest": DIGEST,
                "authority": "casework", "policy": request.policy,
                "subject": {"source": "source", "subjectType": "proposal", "id": ID, "version": "1", "digest": DIGEST},
                "context": {"reference": "native-proposal", "contract": export.contract, "fields": {"reference": "REF-42"}},
                "reviewable": true
            }
        })))
        .mount(&server)
        .await;

    for _ in 0..2 {
        let observation = provider.task_grant_context(&request).await.unwrap();
        assert_eq!(observation.fields["reference"], json!("REF-42"));
    }

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|req| req.url.path() == "/v1/registry")
            .count(),
        1,
        "repeated task_grant_context calls should reuse the cached service binding"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|req| req.url.path() == format!("/v1/proposals/{ID}/task-grant-context"))
            .count(),
        2
    );
}
