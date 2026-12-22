// SPDX-License-Identifier: Apache-2.0
//! The exported contract decides whether a source can be read. The source's
//! build version does not: it only explains a reply this release cannot read.
use super::*;

fn reply(value: Value, version: Option<&str>) -> ResponseTemplate {
    let reply = ResponseTemplate::new(200)
        .insert_header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .insert_header("cache-control", "no-store")
        .insert_header("vary", "authorization, accept")
        .set_body_json(value);
    match version {
        Some(version) => reply.insert_header("registry-engine-version", version),
        None => reply,
    }
}

fn metadata(profile: &str, operation: &str) -> Value {
    json!({
        "metadataVersion":"2", "id":"registry", "version":"1", "revision":DIGEST,
        "recordTypes":[], "operations":[],
        "proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":[],
            "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":[]},
            "actions":[{"actionId":"correct-address","accessProfile":profile,
                "operations":[operation],"readableInputs":[]}]}
    })
}

/// Every read the adapter makes, twice, so the second service read uses its
/// cached binding.
async fn read_every_path(
    version: Option<&str>,
    contract: &ReviewContextContract,
) -> Vec<(&'static str, Result<bool, ReviewContextError>)> {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export.clone())
        .with_task_grant_profile("task-context".into())
        .unwrap();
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
    let document = |fields: bool| {
        let mut context = json!({"reference":"native-proposal","contract":contract});
        if fields {
            context["fields"] = json!({"reference":"REF-42"});
        }
        json!({"id":ID,"actionId":"correct-address","actionRevision":DIGEST,
            "submissionVersion":1,"revision":1,"effectDigest":DIGEST,
            "subject":{"source":"source","subjectType":"proposal","id":ID,"version":"1","digest":DIGEST},
            "context":context,"reviewable":true})
    };
    let mut granted = document(true);
    granted["authority"] = json!("casework");
    granted["policy"] = json!(request.policy);
    for (profile, operation) in [
        ("reviewer", "get-review-context"),
        ("status", "get-review-status"),
        ("task-context", "get-task-grant-context"),
    ] {
        let mut metadata = metadata(profile, operation);
        if profile == "task-context" {
            metadata["proposals"]["actions"][0]["readableContextFields"] = json!(["reference"]);
        }
        Mock::given(method("GET"))
            .and(path("/v1/registry"))
            .and(query_param("accessProfile", profile))
            .respond_with(reply(metadata, version))
            .mount(&server)
            .await;
    }
    for (verb, suffix, value) in [
        ("GET", format!("{ID}/review-context"), document(true)),
        ("GET", format!("{ID}/review-status"), document(false)),
        (
            "GET",
            "review-context".to_owned(),
            json!({"items":[{"id":ID,"status":"visible","context":document(true)}]}),
        ),
        (
            "POST",
            format!("{ID}/task-grant-context"),
            json!({"request":wire_request,"proposal":granted}),
        ),
    ] {
        Mock::given(method(verb))
            .and(path(format!("/v1/proposals/{suffix}")))
            .respond_with(reply(value, version))
            .mount(&server)
            .await;
    }
    let mut reads = Vec::new();
    for _ in 0..2 {
        let display = provider
            .human_display(HumanDisplayRequest {
                include_answers: true,
                identity: &identity,
                source_profile_id: "reviewer",
                credential: EphemeralCredential::new("human-bearer"),
            })
            .await;
        reads.push((
            "human display",
            display.map(|seen| seen.fields["reference"] == json!("REF-42")),
        ));
        let batch = provider
            .human_display_batch(
                std::slice::from_ref(&identity),
                "reviewer",
                EphemeralCredential::new("human-bearer"),
            )
            .await
            .remove(0);
        reads.push((
            "human display batch",
            batch.map(|seen| seen.fields["reference"] == json!("REF-42")),
        ));
        reads.push((
            "service status",
            provider
                .service_status(&identity)
                .await
                .map(|seen| seen.reviewable),
        ));
        reads.push((
            "task grant context",
            provider
                .task_grant_context(&request)
                .await
                .map(|seen| seen.fields["reference"] == json!("REF-42")),
        ));
    }
    reads
}

#[tokio::test]
async fn another_build_with_the_same_contract_is_read_on_every_path() {
    for version in [
        Some(registry_platform_buildinfo::DISPLAY_VERSION),
        Some("999.0.0"),
        Some("not-a-version"),
        None,
    ] {
        for (read, result) in read_every_path(version, &export().contract).await {
            assert_eq!(result, Ok(true), "{read} from version {version:?}");
        }
    }
}

#[tokio::test]
async fn another_contract_releases_no_field_on_any_path_whatever_the_build() {
    let exported = export().contract;
    let other = ContentDigest::parse(DIGEST).unwrap();
    for contract in [
        ReviewContextContract {
            id: "urn:registry:breg:review-context:source:correct-address:other".into(),
            ..exported.clone()
        },
        ReviewContextContract {
            revision: other.clone(),
            ..exported.clone()
        },
        ReviewContextContract {
            schema_digest: other,
            ..exported
        },
    ] {
        for version in [registry_platform_buildinfo::DISPLAY_VERSION, "999.0.0"] {
            for (read, result) in read_every_path(Some(version), &contract).await {
                // The BReg client already refuses a grant that does not echo
                // the contract it asked for.
                let refusal = match read {
                    "task grant context" => ReviewContextError::Invalid,
                    _ => ReviewContextError::ContractChanged,
                };
                assert_eq!(result, Err(refusal), "{read} from version {version}");
            }
        }
    }
}

/// Metadata this release cannot read, from `version`.
async fn read_malformed_metadata(version: Option<&str>) -> ReviewContextError {
    let server = MockServer::start().await;
    let export = export();
    let identity = identity(&export);
    let provider = provider(&server, export);
    let mut metadata = metadata("reviewer", "get-review-context");
    metadata.as_object_mut().unwrap().remove("recordTypes");
    Mock::given(method("GET"))
        .and(path("/v1/registry"))
        .respond_with(reply(metadata, version))
        .mount(&server)
        .await;
    let error = provider
        .human_display(HumanDisplayRequest {
            include_answers: true,
            identity: &identity,
            source_profile_id: "reviewer",
            credential: EphemeralCredential::new("human-bearer"),
        })
        .await
        .expect_err("unreadable metadata releases nothing");
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        1,
        "no subject is read"
    );
    error
}

#[tokio::test]
async fn the_build_version_explains_metadata_that_cannot_be_read() {
    for (version, expected) in [
        (Some("999.0.0"), ReviewContextError::VersionMismatch),
        (
            Some("0.1.0 (canary)"),
            ReviewContextError::VersionUnavailable,
        ),
        (None, ReviewContextError::VersionUnavailable),
        (
            Some(registry_platform_buildinfo::DISPLAY_VERSION),
            ReviewContextError::Invalid,
        ),
    ] {
        let error = read_malformed_metadata(version).await;
        assert_eq!(error, expected, "{version:?}");
        assert!(!error.to_string().contains("canary"));
    }
}
