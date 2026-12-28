// SPDX-License-Identifier: Apache-2.0
//! Submit asks for the documents the answers call for, and its link agrees.
use super::*;

const HEADER: &str = "registry-document-type";

fn source() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../../products/breg/examples/conditional-documents/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value()
}

/// One applicant's draft, driven over HTTP so every refusal is the served one.
struct Applicant {
    fixture: client_http::ClientFixture,
    http: reqwest::Client,
    id: String,
    exchanges: usize,
}

impl Applicant {
    async fn start(source: Value, input: Value) -> Self {
        Self::start_over(
            client_http::ClientFixture::observing(
                compile(source),
                claims("author", "zone-a"),
                "submissions",
                |service| service,
            )
            .await,
            input,
        )
        .await
    }

    async fn start_over(fixture: client_http::ClientFixture, input: Value) -> Self {
        let mut applicant = Self {
            id: String::new(),
            fixture,
            http: registry_platform_httputil::reqwest_client(),
            exchanges: 0,
        };
        applicant.id = applicant.begin(input).await;
        applicant
    }

    /// Start a draft and answer its id.
    async fn begin(&mut self, input: Value) -> String {
        let response = self
            .http
            .post(format!(
                "{}/v1/actions/apply-licence/proposals?accessProfile=clerk",
                self.fixture.http.base_url
            ))
            .header("idempotency-key", self.next_key())
            .json(&json!({"input":input}))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let started: Value = response.json().await.unwrap();
        assert_eq!(status, 201, "{started}");
        started["id"].as_str().unwrap().to_owned()
    }

    async fn read(&self) -> Value {
        let response = self
            .http
            .get(format!(
                "{}/v1/proposals/{}?accessProfile=clerk",
                self.fixture.http.base_url, self.id
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    fn next_key(&mut self) -> String {
        self.exchanges += 1;
        format!("licence-exchange-{}", self.exchanges)
    }

    async fn follow(&mut self, operation: &str, body: Value) -> (u16, Value) {
        let current = self.read().await;
        let link = &current["links"][operation];
        let key = self.next_key();
        self.exchange(link, body, &key).await
    }

    async fn exchange(&self, link: &Value, body: Value, key: &str) -> (u16, Value) {
        let response = self
            .http
            .request(
                link["method"].as_str().unwrap().parse().unwrap(),
                format!(
                    "{}{}?accessProfile=clerk",
                    self.fixture.http.base_url,
                    link["path"].as_str().unwrap()
                ),
            )
            .header("if-match", link["ifMatch"].as_str().unwrap())
            .header("idempotency-key", key)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    async fn upload_with(
        &self,
        slot: &str,
        types: &[&str],
        if_match: &str,
        key: &str,
    ) -> (u16, Value) {
        let mut request = self
            .http
            .patch(format!(
                "{}/v1/proposals/{}/attachments/{slot}?accessProfile=clerk",
                self.fixture.http.base_url, self.id
            ))
            .header("if-match", if_match)
            .header("idempotency-key", key)
            .header("content-type", "text/plain");
        for document_type in types {
            request = request.header(HEADER, *document_type);
        }
        let response = request
            .body(format!("a scanned {slot}"))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    async fn condition(&self) -> String {
        self.read().await["links"]["edit"]["ifMatch"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn upload(&mut self, slot: &str, types: &[&str]) {
        let condition = self.condition().await;
        let key = self.next_key();
        let (status, body) = self.upload_with(slot, types, &condition, &key).await;
        assert_eq!(status, 200, "{slot} {types:?}: {body}");
    }

    async fn remove(&mut self, slot: &str) {
        let condition = self.condition().await;
        let response = self
            .http
            .delete(format!(
                "{}/v1/proposals/{}/attachments/{slot}?accessProfile=clerk",
                self.fixture.http.base_url, self.id
            ))
            .header("if-match", condition)
            .header("idempotency-key", self.next_key())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    /// Submit answers this problem for this slot, and the link says the same.
    async fn refused(&mut self, code: &str, slot: &str) {
        let availability = self.read().await["links"]["submit"]["availability"].clone();
        let (status, problem) = self.follow("submit", json!({})).await;
        let expected = match code {
            "attachment.verification-pending" => (409, "attachment-pending", "refresh"),
            "attachment.verification-rejected" => (422, "invalid-input", "correct-input"),
            "attachment.required" => (422, "attachment-required", "correct-input"),
            "attachment.not-allowed" => (422, "attachment-not-allowed", "correct-input"),
            "attachment.document-type" => (422, "attachment-document-type", "correct-input"),
            _ => unreachable!(),
        };
        assert_eq!(problem["code"], code, "{problem}");
        assert_eq!(problem["fieldPath"], format!("/attachments/{slot}"));
        assert_eq!(availability["available"], false, "{availability}");
        assert_eq!(
            (status, &availability["reason"], &availability["recovery"]),
            (expected.0, &json!(expected.1), &json!(expected.2)),
            "{availability}"
        );
    }

    async fn submitted(&mut self) -> Value {
        let availability = self.read().await["links"]["submit"]["availability"].clone();
        assert_eq!(availability["available"], true, "{availability}");
        let (status, body) = self.follow("submit", json!({})).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    async fn apply(&mut self) -> (u16, Value) {
        let current = self.read().await;
        self.follow(
            "apply",
            json!({"submissionVersion":current["submissionVersion"],
                "effectDigest":current["effectDigest"]}),
        )
        .await
    }

    async fn sql(&self, statement: &str) {
        let changed = self
            .fixture
            .database
            .admin
            .execute(statement, &[])
            .await
            .unwrap();
        assert!(changed > 0, "{statement}");
    }

    async fn count(&self, table: &str) -> i64 {
        self.fixture
            .database
            .admin
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .unwrap()
            .get(0)
    }
}

fn national() -> Value {
    json!({"applicantName":"Ada","nationalityStatus":"national","jurisdiction":"zone-a"})
}

fn foreign() -> Value {
    json!({"applicantName":"Ada","nationalityStatus":"foreign","permitNumber":"P-1",
        "jurisdiction":"zone-a"})
}

#[tokio::test]
async fn submit_asks_for_the_document_an_answer_calls_for() {
    let mut applicant = Applicant::start(source(), foreign()).await;
    applicant
        .refused("attachment.required", "proof-of-identity")
        .await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant
        .refused("attachment.required", "residence-permit")
        .await;
    applicant.upload("residence-permit", &[]).await;
    let submitted = applicant.submitted().await;
    let slots = &submitted["attachments"];
    assert_eq!(
        slots["proof-of-identity"]["value"]["documentType"],
        "passport"
    );
    assert_eq!(slots["proof-of-identity"]["label"], "Proof of identity");
    assert_eq!(
        slots["proof-of-identity"]["documentTypes"][1],
        json!({"id":"national-id","label":"National ID card"})
    );
    assert!(slots["residence-permit"]["value"]
        .get("documentType")
        .is_none());
    let (status, applied) = applicant.apply().await;
    assert_eq!(status, 200, "{applied}");
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn apply_refuses_a_file_whose_stored_type_is_not_the_submitted_one() {
    let mut applicant = Applicant::start(source(), national()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant.submitted().await;
    applicant
        .sql(
            "UPDATE registry_internal.registry_proposal_attachments
                SET document_type='national-id' WHERE slot_id='proof-of-identity'",
        )
        .await;
    let (status, problem) = applicant.apply().await;
    assert_eq!(status, 412, "{problem}");
    assert_eq!(problem["code"], "precondition.failed");
    assert_ne!(applicant.read().await["state"], "applied");
    let licences = applicant.fixture.registry.entities()["licence"]
        .physical_table
        .clone();
    assert_eq!(
        applicant
            .count(&format!("registry_data.\"{licences}\""))
            .await,
        0
    );
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn submit_refuses_a_document_the_answers_no_longer_call_for_and_keeps_it() {
    let mut applicant = Applicant::start(source(), foreign()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant.upload("residence-permit", &[]).await;
    let (status, edited) = applicant.follow("edit", json!({"input":national()})).await;
    assert_eq!(status, 200, "{edited}");
    applicant
        .refused("attachment.not-allowed", "residence-permit")
        .await;
    let kept = applicant.read().await;
    assert_eq!(kept["state"], "draft");
    assert!(kept["attachments"]["residence-permit"]
        .get("value")
        .is_some());
    assert!(kept["effectDigest"].is_null(), "{kept}");
    applicant.remove("residence-permit").await;
    applicant.submitted().await;
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn a_slot_condition_follows_the_document_type_of_another_slot() {
    let mut applicant = Applicant::start(source(), national()).await;
    applicant
        .upload("proof-of-identity", &["national-id"])
        .await;
    applicant
        .refused("attachment.required", "birth-certificate")
        .await;
    applicant.upload("birth-certificate", &[]).await;
    // Only the type changes, which takes a new upload.
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant
        .refused("attachment.not-allowed", "birth-certificate")
        .await;
    applicant
        .upload("proof-of-identity", &["national-id"])
        .await;
    applicant.submitted().await;
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn a_condition_reads_an_untyped_slot_as_present_or_empty() {
    let mut project = source();
    let slots = project["actions"]["apply-licence"]["execution"]["proposal"]["attachments"]
        .as_array_mut()
        .unwrap();
    slots[1]["requiredWhen"] = json!({"field":"residence-permit","isNull":false});
    slots[1]["allowedWhen"] = json!({"field":"residence-permit","isNull":false});
    let mut applicant = Applicant::start(project, foreign()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant.upload("residence-permit", &[]).await;
    applicant
        .refused("attachment.required", "birth-certificate")
        .await;
    applicant.upload("birth-certificate", &[]).await;
    applicant.submitted().await;
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn a_condition_on_today_is_judged_the_same_by_submit_and_its_link() {
    for (expiry, required) in [("2000-01-01", true), ("9999-01-01", false)] {
        let mut project = source();
        let action = &mut project["actions"]["apply-licence"];
        action["inputs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"permit-expiry","type":"date","classification":"internal"}));
        let slot = &mut action["execution"]["proposal"]["attachments"][2];
        slot["requiredWhen"] = json!({"field":"permit-expiry","atMost":{"today":{}}});
        slot.as_object_mut().unwrap().remove("allowedWhen");
        project["project"]["timezone"] = json!("UTC");
        project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("permit-expiry"));
        let mut input = national();
        input["permitExpiry"] = json!(expiry);
        let mut applicant = Applicant::start(project, input).await;
        applicant.upload("proof-of-identity", &["passport"]).await;
        if required {
            applicant
                .refused("attachment.required", "residence-permit")
                .await;
        } else {
            applicant.submitted().await;
        }
        applicant.fixture.finish().await;
    }
}

#[tokio::test]
async fn an_upload_states_exactly_one_type_its_slot_declares() {
    let applicant = Applicant::start(source(), national()).await;
    let condition = applicant.condition().await;
    for (slot, types) in [
        ("proof-of-identity", vec![]),
        ("proof-of-identity", vec!["library-card"]),
        ("proof-of-identity", vec!["passport", "passport"]),
        ("birth-certificate", vec!["passport"]),
        ("birth-certificate", vec![""]),
    ] {
        let (status, problem) = applicant
            .upload_with(slot, &types, &condition, "refused-type")
            .await;
        assert_eq!(status, 422, "{slot} {types:?}: {problem}");
        assert_eq!(problem["code"], "attachment.document-type");
        assert_eq!(problem["fieldPath"], format!("/attachments/{slot}"));
        assert!(!problem.to_string().contains("national-id"), "{problem}");
    }
    let current = applicant.read().await;
    for slot in current["attachments"].as_object().unwrap().values() {
        assert!(slot.get("value").is_none(), "{slot}");
    }
    for table in ["registry_proposal_attachments", "registry_attachment_blobs"] {
        assert_eq!(
            applicant.count(&format!("registry_internal.{table}")).await,
            0,
            "{table}"
        );
    }

    // The statement is part of the request a key names.
    let (status, first) = applicant
        .upload_with("proof-of-identity", &["passport"], &condition, "one-key")
        .await;
    assert_eq!(status, 200, "{first}");
    let (status, replay) = applicant
        .upload_with("proof-of-identity", &["passport"], &condition, "one-key")
        .await;
    assert_eq!((status, &replay), (200, &first));
    let (status, problem) = applicant
        .upload_with("proof-of-identity", &["national-id"], &condition, "one-key")
        .await;
    assert_eq!(status, 409, "{problem}");
    assert_eq!(problem["code"], "idempotency.key-reused");
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn a_draft_file_whose_type_is_missing_or_retired_is_named_before_an_empty_slot() {
    let mut applicant = Applicant::start(source(), foreign()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    // Model a draft from before a package declared, then retired, the types.
    for stored in ["NULL", "'retired-card'"] {
        applicant
            .sql(&format!(
                "UPDATE registry_internal.registry_proposal_attachments SET document_type={stored}
                 WHERE slot_id='proof-of-identity'"
            ))
            .await;
        applicant
            .refused("attachment.document-type", "proof-of-identity")
            .await;
    }
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant.upload("residence-permit", &[]).await;
    applicant.submitted().await;
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn an_unfinished_or_rejected_file_answers_before_any_condition() {
    let verification = proposal_required_attachment::silent_verification();
    let policy = verification.binding_digest();
    let fixture = client_http::ClientFixture::observing(
        compile(source()),
        claims("author", "zone-a"),
        "submissions",
        move |mutations| mutations.with_attachment_verification(verification),
    )
    .await;
    let mut applicant = Applicant::start_over(fixture, national()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    let condition = applicant.condition().await;
    let (status, body) = applicant
        .upload_with("birth-certificate", &[], &condition, "other-file")
        .await;
    assert_eq!(status, 200, "{body}");
    for (verdict, code) in [
        ("pending", "attachment.verification-pending"),
        ("rejected", "attachment.verification-rejected"),
        ("approved", "attachment.not-allowed"),
    ] {
        for (slot, slot_verdict) in [
            ("proof-of-identity", "approved"),
            ("birth-certificate", verdict),
        ] {
            applicant
                .fixture
                .database
                .admin
                .execute(
                    "INSERT INTO registry_internal.registry_attachment_verification
                        (sha256,policy_digest,content_type,verdict)
                     SELECT sha256,$1,content_type,$2
                       FROM registry_internal.registry_proposal_attachments WHERE slot_id=$3
                     ON CONFLICT (sha256,policy_digest,content_type)
                     DO UPDATE SET verdict=EXCLUDED.verdict",
                    &[&policy, &slot_verdict, &slot],
                )
                .await
                .unwrap();
        }
        applicant.refused(code, "birth-certificate").await;
    }
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn the_stated_type_is_frozen_and_follows_the_file_through_revise() {
    // A submission with no review is approved at once, so it cannot be revised.
    let mut reviewed = source();
    reviewed["reviewAuthorities"] =
        json!({"local-review": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    reviewed["actions"]["apply-licence"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"local-review","source":"proposal-test",
        "policy":{"id":"licence","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    let fixture = client_http::ClientFixture::observing(
        compile(reviewed),
        claims("author", "zone-a"),
        "submissions",
        |mutations| mutations.with_review_result_source(local_review_binding()),
    )
    .await;
    let mut applicant = Applicant::start_over(fixture, national()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    let first = applicant.submitted().await["effectDigest"].clone();
    let (status, revised) = applicant.follow("revise", json!({})).await;
    assert_eq!(status, 200, "{revised}");
    assert_eq!(
        revised["attachments"]["proof-of-identity"]["value"]["documentType"],
        "passport"
    );
    applicant
        .upload("proof-of-identity", &["national-id"])
        .await;
    applicant
        .refused("attachment.required", "birth-certificate")
        .await;
    applicant.upload("birth-certificate", &[]).await;
    let second = applicant.submitted().await["effectDigest"].clone();
    assert_ne!(first, second);

    // Erasing the replaced submission erases its stated type and no other.
    let proposal: uuid::Uuid = applicant.id.parse().unwrap();
    let (mut client, task) = applicant.fixture.database.connect_migration().await;
    registry_breg::proposal_retention::erase_proposal_detail(
        &mut client,
        &applicant.fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "apply-licence",
            proposal_id: proposal,
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    let stated = applicant
        .fixture
        .database
        .admin
        .query(
            "SELECT document_type FROM registry_internal.registry_proposal_attachments
              WHERE proposal_id=$1 AND slot_id='proof-of-identity' ORDER BY submission_version",
            &[&proposal],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<_, Option<String>>(0))
        .collect::<Vec<_>>();
    assert_eq!(stated, [None, Some("national-id".to_owned())]);
    drop(client);
    task.abort();
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn a_reviewer_reads_and_opens_the_document_the_applicant_stated() {
    let mut source = source();
    source["actions"]["apply-licence"]["execution"]["proposal"]["reviewContext"] = json!({
        "id":"review-licence","fields":{
            "identity":{"type":"document","slot":"proof-of-identity"},
            "permit":{"type":"document","slot":"residence-permit"},
            "birthCertificate":{"type":"document","slot":"birth-certificate"}}});
    // The reviewer is another person, whose profile opens the review and
    // nothing else of the Proposal.
    let mut reviewer = source["accessProfiles"]["clerk"].clone();
    reviewer["default"] = json!(false);
    let permissions = reviewer["permissions"].as_object_mut().unwrap();
    permissions.remove("actions");
    permissions["proposals"] = json!([{
        "action":"apply-licence","operations":["get-review-context"],
        "readableContextFields":["identity", "permit", "birthCertificate"],
        "targets":permissions["proposals"][0]["targets"]}]);
    source["accessProfiles"]["reviewer"] = reviewer;
    let mut applicant = Applicant::start(source, foreign()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant.upload("residence-permit", &[]).await;
    applicant.submitted().await;

    let reviewer = applicant
        .fixture
        .client_for(claims("reviewer", "zone-a"))
        .await;
    for path in ["", "/attachments/proof-of-identity"] {
        for profile in ["reviewer", "clerk"] {
            let refused = applicant
                .http
                .get(format!(
                    "{}/v1/proposals/{}{path}?accessProfile={profile}",
                    reviewer.base_url, applicant.id
                ))
                .send()
                .await
                .unwrap();
            assert!(
                [403, 404].contains(&refused.status().as_u16()),
                "{profile} {path}: {}",
                refused.status()
            );
        }
    }
    let client = &reviewer.client;
    let metadata = client
        .registry_contract(Some("reviewer"))
        .await
        .unwrap()
        .value;
    let binding = metadata
        .select_proposal_review_context("reviewer", "apply-licence")
        .unwrap();
    let context = client
        .read_proposal_review_by_id(&binding, &applicant.id)
        .await
        .unwrap()
        .value;
    let served = serde_json::to_value(&context).unwrap();
    let fields = &served["context"]["fields"];
    assert_eq!(fields["identity"]["documentType"], "passport");
    assert!(fields["permit"].get("documentType").is_none(), "{fields}");
    assert!(fields["birthCertificate"].is_null(), "{fields}");
    let downloaded = client
        .download_proposal_review_document(&binding, &context, "identity")
        .await
        .unwrap();
    assert_eq!(downloaded.value.as_bytes(), b"a scanned proof-of-identity");
    drop(reviewer);

    let action = &applicant.fixture.registry.actions().actions[0];
    let exported = registry_breg::compiler::review_context::compile_schema(
        &applicant.fixture.registry,
        action,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        served["context"]["contract"]["schemaDigest"],
        json!(exported.digest)
    );
    let (status, applied) = applicant.apply().await;
    assert_eq!(status, 200, "{applied}");
    applicant.fixture.finish().await;
}

/// A new package renames a document type and asks for one more file. Open
/// submissions keep the answer they were given. Drafts meet the new rules.
#[tokio::test]
async fn an_activation_judges_drafts_again_and_carries_what_was_submitted() {
    // This upgrade fixture has no external delivery service or destination.
    let mut source = source();
    source["actions"]["apply-licence"]["execution"]["proposal"]["hooks"] = json!([]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims("author", "zone-a"),
        |mutations| mutations,
        None,
    )
    .await;
    let mut applicant = Applicant::start_over(fixture, national()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    let frozen = applicant.submitted().await;
    let submitted = applicant.id.clone();
    applicant.id = applicant.begin(national()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;

    let mut successor = source.clone();
    let slots = &mut successor["actions"]["apply-licence"]["execution"]["proposal"]["attachments"];
    for slot in slots.as_array_mut().unwrap() {
        match slot["id"].as_str().unwrap() {
            "proof-of-identity" => slot["documentTypes"][0]["id"] = json!("travel-document"),
            "residence-permit" => {
                slot["required"] = json!(true);
                slot.as_object_mut().unwrap().remove("requiredWhen");
                slot.as_object_mut().unwrap().remove("allowedWhen");
            }
            _ => {}
        }
    }
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &applicant.fixture,
        &applicant.fixture.registry,
        &applicant.fixture.identity,
        &published.predecessor(),
        &successor,
    )
    .await;
    applicant.fixture = client_http::ClientFixture::from_activated(
        applicant.fixture.database,
        package.registry().clone(),
        identity,
        claims("author", "zone-a"),
    )
    .await;

    applicant
        .refused("attachment.document-type", "proof-of-identity")
        .await;
    applicant
        .upload("proof-of-identity", &["travel-document"])
        .await;
    applicant
        .refused("attachment.required", "residence-permit")
        .await;
    applicant.upload("residence-permit", &[]).await;
    applicant.submitted().await;

    applicant.id = submitted;
    let carried = applicant.read().await;
    assert_eq!(carried["effectDigest"], frozen["effectDigest"]);
    assert_eq!(
        carried["attachments"]["proof-of-identity"]["value"]["documentType"],
        "passport"
    );
    let (status, applied) = applicant.apply().await;
    assert_eq!(status, 200, "{applied}");
    applicant.fixture.finish().await;
}

#[tokio::test]
async fn one_committed_submission_after_conditional_upload_and_retry() {
    use axum::{
        body::Bytes,
        http::{HeaderMap, StatusCode},
    };
    use registry_breg::hooks::{HookDeliveryService, HookWorkOutcome};
    use registry_platform_crypto::delivery_signature::{
        verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
    };
    use std::{sync::Arc, time::Duration};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send, mut received) = tokio::sync::mpsc::channel(2);
    let app = axum::Router::new().route(
        "/records",
        axum::routing::post(move |headers: HeaderMap, body: Bytes| async move {
            send.send((headers, body)).await.unwrap();
            StatusCode::NO_CONTENT
        }),
    );
    let receiver = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let registry = compile(source());
    let destinations = Arc::new(committed_events::destination(
        &registry,
        "submissions",
        Some(port),
    ));
    let fixture = client_http::ClientFixture::start_with_services(
        registry,
        claims("author", "zone-a"),
        super::postgres_harness::TestDatabase::create(8).await,
        registry_breg::attachment_storage::AttachmentStorage::Database,
        Some(destinations.clone()),
        |service| service,
    )
    .await;
    let delivery = HookDeliveryService::new(
        fixture.pool.clone(),
        destinations,
        Arc::new(registry_breg::hooks::local_hook_handlers(
            &fixture.registry,
            &fixture.identity.activation_id,
        )),
        fixture.registry.clone(),
        fixture.identity.clone(),
        "client-capability-test",
        registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        fixture.database.audit(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![0x61; 32].into(),
            )
            .unwrap(),
        ),
    );
    let mut applicant = Applicant::start_over(fixture, foreign()).await;
    applicant.upload("proof-of-identity", &["passport"]).await;
    applicant
        .refused("attachment.required", "residence-permit")
        .await;
    applicant.upload("residence-permit", &[]).await;
    assert!(applicant.fixture.committed_events().await.is_empty());
    let current = applicant.read().await;
    let link = &current["links"]["submit"];
    let key = applicant.next_key();
    let first = applicant.exchange(link, json!({}), &key).await;
    assert_eq!(first.0, 200);
    let replay = applicant.exchange(link, json!({}), &key).await;
    assert_eq!(replay, first);
    let events = applicant.fixture.committed_events().await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.event_type, "proposal.submitted");
    assert_eq!(event.data["actionId"], "apply-licence");
    assert_eq!(event.data["proposalId"], applicant.id);
    assert_eq!(
        event.data["submissionVersion"],
        first.1["submissionVersion"]
    );
    assert!(!event.data.to_string().contains("passport"));
    assert!(!event.data.to_string().contains("P-1"));
    assert_eq!(
        delivery.deliver_once().await,
        Ok(HookWorkOutcome::Delivered)
    );
    assert_eq!(delivery.deliver_once().await, Ok(HookWorkOutcome::Idle));
    let (headers, body) = received.try_recv().unwrap();
    assert!(received.try_recv().is_err());
    assert_eq!(
        body.as_ref(),
        event.to_canonical_bytes(&Default::default()).unwrap()
    );
    assert_eq!(
        headers["webhook-id"].to_str().unwrap(),
        event.id.to_string()
    );
    verify(
        &DeliveryKeys::new(
            DeliveryKey::new(&committed_events::SIGNING_KEY).unwrap(),
            None,
        )
        .unwrap(),
        SignedContent {
            id: headers["webhook-id"].to_str().unwrap(),
            timestamp: headers["webhook-timestamp"].to_str().unwrap(),
            signature: headers["webhook-signature"].to_str().unwrap(),
            body: &body,
        },
        std::time::SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .unwrap();
    receiver.abort();
    applicant.fixture.finish().await;
}
