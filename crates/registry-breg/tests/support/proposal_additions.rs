// SPDX-License-Identifier: Apache-2.0
use super::*;

#[path = "proposal_additions_authority.rs"]
mod authority;

fn addition_source() -> Value {
    let mut source = registry_source(false);
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let proposal = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    proposal["review"] = json!({"type":"required","authority":"local-review","source":"proposal-test",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    proposal["additions"] = json!({"id":"other","maximumBytes":32,"maximumCount":2,"contentTypes":["text/plain"],"classification":"restricted"});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("add"));
    grant["readableAttachments"]
        .as_array_mut()
        .unwrap()
        .push(json!("other"));
    grant["writableAttachments"]
        .as_array_mut()
        .unwrap()
        .push(json!("other"));
    source
}

async fn fixture() -> client_http::ClientFixture {
    let review = std::sync::Arc::new(LocalReview {
        calls: 0.into(),
        mode: 0.into(),
        result_id: uuid::Uuid::new_v4(),
    });
    client_http::ClientFixture::start_with_mutations(
        compile(addition_source()),
        claims("author", "zone-a"),
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(local_review_binding(), review)
        },
    )
    .await
}

async fn add(
    fixture: &client_http::ClientFixture,
    id: &str,
    etag: &str,
    key: &str,
    content_type: &str,
    bytes: &[u8],
) -> reqwest::Response {
    registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}/v1/proposals/{id}/additions/other?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("if-match", etag)
        .header("idempotency-key", key)
        .header("content-type", content_type)
        .body(bytes.to_vec())
        .send()
        .await
        .unwrap()
}

async fn submitted_addition_proposal(
    fixture: &client_http::ClientFixture,
    prefix: &str,
) -> registry_breg_client::BRegProposal {
    let draft = start(fixture, "Supporting files", &format!("{prefix}-start")).await;
    fixture
        .http
        .client
        .execute_proposal(
            &fixture
                .http
                .client
                .prepare_proposal(
                    &draft,
                    "submit",
                    json!({}),
                    &key(&format!("{prefix}-submit")),
                )
                .unwrap(),
        )
        .await
        .unwrap()
        .value
}

#[tokio::test]
async fn additions_remain_readable_after_the_operator_lowers_the_count_limit() {
    let fixture = fixture().await;
    let mut proposal = submitted_addition_proposal(&fixture, "count-lowered").await;
    for index in 0..2 {
        proposal = fixture
            .http
            .client
            .add_proposal_addition(
                &proposal,
                "other",
                "text/plain",
                b"retained",
                &key(&format!("count-lowered-{index}")),
            )
            .await
            .unwrap()
            .value;
    }
    let mut next = addition_source();
    next["actions"]["correct-name"]["execution"]["proposal"]["additions"]["maximumCount"] =
        json!(1);
    let next = proposal_activation::stating(&next, "correct-name", "continue");
    let (registry, identity) = proposal_activation::activate_successor(&fixture, &next).await;
    let current = successor_client(&fixture, registry, identity).await;
    let raw = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}?accessProfile=clerk",
            current.base_url,
            proposal.id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status(), 200);
    let value: Value = raw.json().await.unwrap();
    assert_eq!(value["additions"]["other"]["maximumCount"], 1);
    assert_eq!(
        value["additions"]["other"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        value["additions"]["other"]["links"]["add"]["availability"]["reason"],
        "limit-reached"
    );
    let contract = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value;
    let retained = current
        .client
        .get_proposal(
            &contract.select_proposal_get("clerk").unwrap(),
            proposal.id(),
        )
        .await
        .expect("a lower limit preserves readable retained additions")
        .value;
    let file = retained.addition_slot("other").unwrap().items()[0].id();
    assert_eq!(
        current
            .client
            .download_proposal_addition(&retained, file)
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"retained"
    );
    drop(current);
    fixture.finish().await;
}

#[tokio::test]
async fn additions_report_a_failed_body_read_as_an_invalid_request() {
    use tower::util::ServiceExt;
    struct FailedBody;
    impl futures_core::Stream for FailedBody {
        type Item = Result<axum::body::Bytes, std::io::Error>;
        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(Some(Err(std::io::Error::other("synthetic aborted body"))))
        }
    }
    let fixture = fixture().await;
    let proposal = submitted_addition_proposal(&fixture, "aborted-body").await;
    let value = serde_json::to_value(&proposal).unwrap();
    let etag = value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    let app = registry_breg::api::router(fixture.service())
        .layer(axum::Extension(claims("author", "zone-a")));
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/proposals/{}/additions/other?accessProfile=clerk",
                    proposal.id()
                ))
                .header("if-match", etag)
                .header("idempotency-key", "aborted-file")
                .header("content-type", "text/plain")
                .body(axum::body::Body::from_stream(FailedBody))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let bytes = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["code"], "request.invalid");
    fixture.finish().await;
}

#[tokio::test]
async fn additions_keep_the_submission_and_digest_but_fence_tabs_and_replay() {
    let fixture = fixture().await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "add-start").await;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("add-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let before = serde_json::to_value(&submitted).unwrap();
    let etag = before["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .expect("add link");
    let first = add(
        &fixture,
        submitted.id(),
        etag,
        "addition-one",
        "text/plain",
        b"first",
    )
    .await;
    assert_eq!(first.status(), 200);
    let new_etag = first.headers()["etag"].to_str().unwrap().to_owned();
    let first_bytes = first.bytes().await.unwrap();
    let added: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(added["state"], "submitted");
    assert_eq!(added["submissionVersion"], before["submissionVersion"]);
    assert_eq!(added["effectDigest"], before["effectDigest"]);
    assert_ne!(new_etag, etag);
    assert!(added["revision"].as_u64().unwrap() > before["revision"].as_u64().unwrap());
    let replay = add(
        &fixture,
        submitted.id(),
        etag,
        "addition-one",
        "text/plain",
        b"first",
    )
    .await;
    assert_eq!(replay.status(), 200);
    assert_eq!(replay.bytes().await.unwrap(), first_bytes);
    assert_eq!(
        add(
            &fixture,
            submitted.id(),
            etag,
            "addition-one",
            "text/plain",
            b"changed"
        )
        .await
        .status(),
        409
    );
    assert_eq!(
        add(
            &fixture,
            submitted.id(),
            etag,
            "addition-stale",
            "text/plain",
            b"second"
        )
        .await
        .status(),
        412
    );
    for (kind, bytes, status, code) in [
        (
            "application/pdf",
            b"file".as_slice(),
            415,
            "attachment.content-type",
        ),
        (
            "text/plain",
            b"012345678901234567890123456789012",
            413,
            "attachment.too-large",
        ),
        ("text/plain", b"", 400, "request.invalid"),
    ] {
        let refusal = add(
            &fixture,
            submitted.id(),
            &new_etag,
            "addition-refused",
            kind,
            bytes,
        )
        .await;
        assert_eq!(refusal.status(), status);
        assert_eq!(refusal.json::<Value>().await.unwrap()["code"], code);
    }
    let download = &added["additions"]["other"]["items"][0]["links"]["download"];
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}{}&accessProfile=clerk",
            fixture.http.base_url,
            download["path"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.bytes().await.unwrap(), b"first".as_slice());
    let second = add(
        &fixture,
        submitted.id(),
        &new_etag,
        "addition-two",
        "text/plain",
        b"second",
    )
    .await;
    assert_eq!(second.status(), 200);
    let etag = second.headers()["etag"].to_str().unwrap().to_owned();
    let second: Value = second.json().await.unwrap();
    assert_eq!(
        second["additions"]["other"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        second["additions"]["other"]["links"]["add"]["availability"]["reason"],
        "limit-reached"
    );
    let limited = add(
        &fixture,
        submitted.id(),
        &etag,
        "addition-three",
        "text/plain",
        b"third",
    )
    .await;
    assert_eq!(limited.status(), 409);
    assert_eq!(
        limited.json::<Value>().await.unwrap()["code"],
        "attachment.limit-reached"
    );
    let rows = fixture.database.admin.query("SELECT payload FROM registry_internal.registry_outbox WHERE event_type='proposal.added'", &[]).await.unwrap();
    assert_eq!(rows.len(), 2);
    fixture.finish().await;
}

#[tokio::test]
async fn additions_keep_shared_blobs_live_until_their_retention_erases_them() {
    let fixture = fixture().await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "retained-add-start").await;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("retained-add-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let before = serde_json::to_value(&submitted).unwrap();
    let etag = before["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    let added = add(
        &fixture,
        submitted.id(),
        etag,
        "retained-add-one",
        "text/plain",
        b"shared",
    )
    .await;
    assert_eq!(added.status(), 200);
    let added: Value = added.json().await.unwrap();
    let other = start(&fixture, "Other", "other-add-start").await;
    let uploaded = client
        .upload_proposal_attachment(
            &other,
            "support",
            "text/plain",
            b"shared",
            &key("shared-upload"),
        )
        .await
        .unwrap()
        .value;
    client
        .delete_proposal_attachment(&uploaded, "support", &key("shared-remove"))
        .await
        .unwrap();
    let path = added["additions"]["other"]["items"][0]["links"]["download"]["path"]
        .as_str()
        .unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}{}&accessProfile=clerk",
            fixture.http.base_url, path
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "removing the draft file must keep the addition's bytes"
    );
    assert_eq!(response.bytes().await.unwrap(), b"shared".as_slice());
    let current = client.read_proposal(&submitted).await.unwrap().value;
    client
        .execute_proposal(
            &client
                .prepare_proposal(&current, "cancel", json!({}), &key("retained-add-cancel"))
                .unwrap(),
        )
        .await
        .unwrap();
    let (mut migration, task) = fixture.database.connect_migration().await;
    let erased = registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "correct-name",
            proposal_id: uuid::Uuid::parse_str(submitted.id()).unwrap(),
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(erased.attachment_references, 1);
    let row = fixture.database.admin.query_one("SELECT
        (SELECT count(*) FROM registry_internal.registry_proposal_additions WHERE erased_at IS NULL),
        (SELECT count(*) FROM registry_internal.registry_attachment_blobs)", &[]).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), 0);
    assert_eq!(row.get::<_, i64>(1), 0);
    drop(migration);
    task.abort();
    fixture.finish().await;
}

#[tokio::test]
async fn additions_reviewer_reads_live_files_under_the_exact_context_binding() {
    let mut source = addition_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] = json!({"id":"supporting-review",
        "fields":{"otherDocuments":{"type":"additions","slot":"other"}}});
    let mut reviewer = source["accessProfiles"]["clerk"].clone();
    reviewer["default"] = json!(false);
    reviewer["permissions"]["actions"] = json!([]);
    reviewer["permissions"]["records"] = json!([]);
    let grant = &mut reviewer["permissions"]["proposals"][0];
    grant["operations"] = json!(["get-review-context"]);
    grant.as_object_mut().unwrap().remove("party");
    grant["readableInputs"] = json!([]);
    grant["readableAttachments"] = json!([]);
    grant["writableAttachments"] = json!([]);
    grant["readableContextFields"] = json!(["otherDocuments"]);
    source["accessProfiles"]["reviewer"] = reviewer;
    let mut hidden = source["accessProfiles"]["clerk"].clone();
    hidden["default"] = json!(false);
    hidden["permissions"]["actions"] = json!([]);
    hidden["permissions"]["proposals"][0]["operations"] = json!(["get"]);
    hidden["permissions"]["proposals"][0]["readableAttachments"] = json!([]);
    hidden["permissions"]["proposals"][0]["writableAttachments"] = json!([]);
    source["accessProfiles"]["no-files"] = hidden;
    let review = std::sync::Arc::new(LocalReview {
        calls: 0.into(),
        mode: 0.into(),
        result_id: uuid::Uuid::new_v4(),
    });
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        claims("author", "zone-a"),
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(local_review_binding(), review)
        },
    )
    .await;
    let reviewer_http = client_http::ClientHttp::start(
        registry_breg::api::router(fixture.service()),
        claims("reviewer", "zone-a"),
    )
    .await;
    let draft = start(&fixture, "Reviewed", "review-add-start").await;
    let client = &fixture.http.client;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("review-add-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let value = serde_json::to_value(&submitted).unwrap();
    let etag = value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    let added = add(
        &fixture,
        submitted.id(),
        etag,
        "review-add-one",
        "text/plain",
        b"review-file",
    )
    .await;
    assert_eq!(added.status(), 200);
    let added: Value = added.json().await.unwrap();
    let context = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}/review-context?accessProfile=reviewer",
            reviewer_http.base_url,
            submitted.id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(context.status(), 200);
    let context: Value = context.json().await.unwrap();
    assert_eq!(context["effectDigest"], added["effectDigest"]);
    let documents = context["context"]["fields"]["otherDocuments"]
        .as_array()
        .unwrap();
    assert_eq!(documents.len(), 1);
    let path = documents[0]["download"]["path"].as_str().unwrap();
    assert!(path.contains("/additions/"));
    let downloaded = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}{}&accessProfile=reviewer",
            reviewer_http.base_url, path
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(downloaded.status(), 200);
    assert_eq!(downloaded.bytes().await.unwrap(), b"review-file".as_slice());
    let wrong = path.replace("submissionVersion=1", "submissionVersion=2");
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}{}&accessProfile=reviewer",
                reviewer_http.base_url, wrong
            ))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let wrong = path.replace(
        "reviewContextField=otherDocuments",
        "reviewContextField=missing",
    );
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}{}&accessProfile=reviewer",
                reviewer_http.base_url, wrong
            ))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    for digest in [
        context["effectDigest"].as_str().unwrap(),
        context["context"]["contract"]["schemaDigest"]
            .as_str()
            .unwrap(),
    ] {
        let wrong = path.replace(
            &digest.replace(':', "%3A"),
            &format!("sha256%3A{}", "f".repeat(64)),
        );
        assert_eq!(
            registry_platform_httputil::reqwest_client()
                .get(format!(
                    "{}{}&accessProfile=reviewer",
                    reviewer_http.base_url, wrong
                ))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let hidden = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}?accessProfile=no-files",
            fixture.http.base_url,
            submitted.id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(hidden.status(), 200);
    assert!(hidden
        .json::<Value>()
        .await
        .unwrap()
        .get("additions")
        .is_none());
    let download = added["additions"]["other"]["items"][0]["links"]["download"]["path"]
        .as_str()
        .unwrap();
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}{}&accessProfile=no-files",
                fixture.http.base_url, download
            ))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let current = client.read_proposal(&submitted).await.unwrap().value;
    let revised = client
        .execute_proposal(
            &client
                .prepare_proposal(&current, "revise", json!({}), &key("review-add-revise"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let revised = serde_json::to_value(&revised).unwrap();
    assert_eq!(revised["submissionVersion"], 2);
    assert!(revised["additions"]["other"]["items"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}{}&accessProfile=reviewer",
                reviewer_http.base_url, path
            ))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    drop(reviewer_http);
    fixture.finish().await;
}

#[tokio::test]
async fn additions_leave_the_frozen_manifest_unchanged_and_apply_still_succeeds() {
    let review = std::sync::Arc::new(LocalReview {
        calls: 0.into(),
        mode: 0.into(),
        result_id: uuid::Uuid::new_v4(),
    });
    let injected = review.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(addition_source()),
        claims("author", "zone-a"),
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(local_review_binding(), injected)
        },
    )
    .await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "Applied", "apply-add-start").await;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("apply-add-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    let snapshot: Value = fixture.database.admin.query_one("SELECT snapshot FROM registry_internal.registry_proposal_submissions WHERE proposal_id=$1", &[&id]).await.unwrap().get(0);
    let value = serde_json::to_value(&submitted).unwrap();
    let etag = value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    assert_eq!(
        add(
            &fixture,
            submitted.id(),
            etag,
            "apply-add-one",
            "text/plain",
            b"support"
        )
        .await
        .status(),
        200
    );
    let after: Value = fixture.database.admin.query_one("SELECT snapshot FROM registry_internal.registry_proposal_submissions WHERE proposal_id=$1", &[&id]).await.unwrap().get(0);
    assert_eq!(after, snapshot);
    retain_queue_review(
        &fixture,
        &submitted,
        &review,
        registry_review_client::ReviewResultStatus::Approved,
        false,
        true,
    )
    .await;
    let current = client.read_proposal(&submitted).await.unwrap().value;
    let current_value = serde_json::to_value(&current).unwrap();
    let closed = current_value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    assert_eq!(
        add(
            &fixture,
            current.id(),
            closed,
            "approved-add",
            "text/plain",
            b"too late"
        )
        .await
        .status(),
        412
    );
    let applied = client
        .execute_proposal(
            &client
                .prepare_proposal(
                    &current,
                    "apply",
                    json!({"submissionVersion":current.submission_version(),
        "effectDigest":current.effect_digest().unwrap()}),
                    &key("apply-after-addition"),
                )
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    fixture.finish().await;
}

#[tokio::test]
async fn additions_emit_a_value_free_event_and_enqueue_the_selected_hook() {
    let mut source = addition_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["hooks"] = json!([{"id":"on-add","transitions":["added"],
        "handler":{"type":"rhai","script":"hooks/on-add.rhai","abi":"registry.hook-handler/v1"}}]);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "hooks/on-add.rhai".into(),
            bytes: b"fn handle(ctx) { #{answer: \"none\"} }".to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap();
    let review = std::sync::Arc::new(LocalReview {
        calls: 0.into(),
        mode: 0.into(),
        result_id: uuid::Uuid::new_v4(),
    });
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry,
        claims("author", "zone-a"),
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(local_review_binding(), review)
        },
    )
    .await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "Event", "event-add-start").await;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("event-add-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let value = serde_json::to_value(&submitted).unwrap();
    let etag = value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap();
    assert_eq!(
        add(
            &fixture,
            submitted.id(),
            etag,
            "event-add-one",
            "text/plain",
            b"addition-private-bytes-canary"
        )
        .await
        .status(),
        200
    );
    let row = fixture.database.admin.query_one("SELECT payload FROM registry_internal.registry_outbox WHERE event_type='proposal.added'",&[]).await.unwrap();
    let bytes: Vec<u8> = row.get(0);
    assert!(!String::from_utf8_lossy(&bytes).contains("addition-private-bytes-canary"));
    let envelope = registry_platform_hooks::HookEnvelope::from_canonical_bytes(
        &bytes,
        &registry_platform_hooks::EnvelopeLimits::default(),
    )
    .unwrap();
    assert_eq!(envelope.data["transition"], "added");
    assert_eq!(envelope.data["state"], "submitted");
    assert_eq!(envelope.data["fromState"], "submitted");
    let hooks:i64 = fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_webhook_deliveries d
        JOIN registry_internal.registry_outbox e USING (event_id) WHERE e.event_type='proposal.added'",&[]).await.unwrap().get(0);
    assert_eq!(hooks, 1);
    let audit = serde_json::to_string(&fixture.audit_capture.entries()).unwrap();
    assert!(!audit.contains("addition-private-bytes-canary"));
    let row = fixture.database.admin.query_one("SELECT added_by,added_at IS NOT NULL FROM registry_internal.registry_proposal_additions",&[]).await.unwrap();
    assert!(row.get::<_, String>(0).starts_with("hmac-sha256:"));
    assert!(row.get::<_, bool>(1));
    fixture.finish().await;
}

#[tokio::test]
async fn additions_refuse_draft_approved_rejected_cancelled_and_revised_work() {
    for state in ["draft", "approved", "rejected", "cancelled", "revised"] {
        let source = addition_source();
        let policy =
            source["actions"]["correct-name"]["execution"]["proposal"]["review"]["policy"].clone();
        let review = std::sync::Arc::new(LocalReview {
            calls: 0.into(),
            mode: 0.into(),
            result_id: uuid::Uuid::new_v4(),
        });
        let injected = review.clone();
        let fixture = client_http::ClientFixture::start_with_mutations(
            compile(source),
            claims("author", "zone-a"),
            move |mutations| {
                mutations.with_proposal_review_substitute_for_test(local_review_binding(), injected)
            },
        )
        .await;
        let client = &fixture.http.client;
        let draft = start(&fixture, "Closed", &format!("{state}-add-start")).await;
        let mut current = if state == "draft" {
            draft
        } else {
            client
                .execute_proposal(
                    &client
                        .prepare_proposal(
                            &draft,
                            "submit",
                            json!({}),
                            &key(&format!("{state}-add-submit")),
                        )
                        .unwrap(),
                )
                .await
                .unwrap()
                .value
        };
        match state {
            "approved" => {
                retain_queue_review(
                    &fixture,
                    &current,
                    &review,
                    registry_review_client::ReviewResultStatus::Approved,
                    false,
                    true,
                )
                .await
            }
            "rejected" => inject_review_decision(&fixture, &review, policy, "rejected").await,
            "cancelled" | "revised" => {
                let operation = if state == "cancelled" {
                    "cancel"
                } else {
                    "revise"
                };
                current = client
                    .execute_proposal(
                        &client
                            .prepare_proposal(
                                &current,
                                operation,
                                json!({}),
                                &key(&format!("{state}-add-close")),
                            )
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .value;
            }
            _ => {}
        }
        let current = client.read_proposal(&current).await.unwrap().value;
        let value = serde_json::to_value(&current).unwrap();
        let link = &value["additions"]["other"]["links"]["add"];
        assert_eq!(link["availability"]["available"], false, "{state}");
        if state == "approved" {
            assert_waits_for_the_application(&value, link, state);
        }
        let refusal = add(
            &fixture,
            current.id(),
            link["ifMatch"].as_str().unwrap(),
            &format!("{state}-add-refused"),
            "text/plain",
            b"closed",
        )
        .await;
        assert_eq!(
            refusal.status(),
            if state == "rejected" { 409 } else { 412 },
            "{state}"
        );
        if state == "rejected" {
            assert_eq!(
                refusal.json::<Value>().await.unwrap()["code"],
                "proposal.rejected"
            );
        }
        fixture.finish().await;
    }
}

#[tokio::test]
async fn proposal_form_storage_exists_even_before_any_entry_is_added() {
    let fixture = fixture().await;
    for table in [
        "registry_proposal_form_entries",
        "registry_proposal_review_ask_form_entries",
    ] {
        let qualified = format!("registry_internal.{table}");
        let installed: bool = fixture
            .database
            .admin
            .query_one("SELECT to_regclass($1) IS NOT NULL", &[&qualified])
            .await
            .unwrap()
            .get(0);
        assert!(installed, "missing form storage: {table}");
    }
    fixture.finish().await;
}

#[tokio::test]
async fn add_form_route_reports_an_undeclared_form_on_a_visible_submission() {
    let fixture = fixture().await;
    let submitted = submitted_addition_proposal(&fixture, "undeclared-form").await;
    let before = serde_json::to_value(&submitted).unwrap();
    let etag = before["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .expect("current submission ETag");
    let response = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}/v1/proposals/{}/additional-forms/unknown?accessProfile=clerk",
            fixture.http.base_url,
            submitted.id()
        ))
        .header("if-match", etag)
        .header("idempotency-key", "unknown-form-entry")
        .json(&json!({"input":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let problem: Value = response.json().await.expect("typed Proposal refusal");
    assert_eq!(problem["code"], "proposal.form-undeclared", "{problem}");
    fixture.finish().await;
}

#[tokio::test]
async fn adding_a_form_entry_preserves_the_submission_and_fences_replay_and_limits() {
    let mut source = addition_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["additionalForms"] = json!({
        "household-details":{
            "maximumCount":1,
            "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]
        },
        "housing-details":{
            "maximumCount":1,
            "inputs":[{"id":"rented","type":"boolean","required":false,"classification":"restricted"}]
        }
    });
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["readableForms"] = json!(["household-details"]);
    grant["writableForms"] = json!(["household-details", "housing-details"]);
    let fixture = authority::with_source(source).await;
    let submitted = submitted_addition_proposal(&fixture, "form-entries").await;
    let before = serde_json::to_value(&submitted).unwrap();
    let etag = before["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .expect("current submission ETag");
    let http = registry_platform_httputil::reqwest_client();
    let url = format!(
        "{}/v1/proposals/{}/additional-forms/household-details?accessProfile=clerk",
        fixture.http.base_url,
        submitted.id()
    );
    let add = |etag: Option<&str>, key: &str, input: Value| {
        let request = http
            .post(&url)
            .header("idempotency-key", key)
            .json(&json!({"input":input}));
        match etag {
            Some(etag) => request.header("if-match", etag),
            None => request,
        }
        .send()
    };
    for (input, field) in [
        (json!({}), "/input/householdSize"),
        (json!({"householdSize":"four"}), "/input/householdSize"),
        (json!({"householdSize":4,"unknownCanary":true}), "/input"),
        (json!({"householdSize":4,"unknown/canary":true}), "/input"),
        (json!(["malformed-canary"]), "/input"),
    ] {
        let response = add(Some(etag), "invalid-form", input).await.unwrap();
        assert_eq!(response.status(), 400);
        let problem: Value = response.json().await.unwrap();
        assert_eq!(problem["code"], "request.invalid", "{problem}");
        assert_eq!(problem["fieldPath"], field, "{problem}");
    }
    for (body, location) in [
        (json!({}), Some("/input")),
        (json!({"input":null}), Some("/input")),
        (
            json!({"input":{"householdSize":4},"extraCanary":true}),
            None,
        ),
    ] {
        let response = http
            .post(&url)
            .header("if-match", etag)
            .header("idempotency-key", "malformed-form-envelope")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        let problem: Value = response.json().await.unwrap();
        assert_eq!(problem["code"], "request.invalid", "{problem}");
        assert_eq!(
            problem.get("fieldPath").and_then(Value::as_str),
            location,
            "{problem}"
        );
        if location.is_none() {
            assert!(problem.get("fieldPath").is_none(), "{problem}");
            assert!(!problem.to_string().contains("extraCanary"), "{problem}");
        }
    }
    // No required field is missing, but an entry must still contain a value.
    let empty = add_form(
        &fixture.http.base_url,
        submitted.id(),
        "housing-details",
        etag,
        "empty-optional-form",
        json!({}),
    )
    .await;
    assert_eq!(empty.status(), 400);
    let problem: Value = empty.json().await.unwrap();
    assert_eq!(problem["code"], "request.invalid");
    assert_eq!(problem["fieldPath"], "/input");
    let input = json!({"householdSize":4});
    let missing = add(None, "missing-if-match", input.clone()).await.unwrap();
    assert_eq!(missing.status(), 428);
    assert_eq!(
        missing.json::<Value>().await.unwrap()["code"],
        "precondition.required"
    );
    let client = &fixture.http.client;
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let blocked = key("prevent-form");
    let late = client
        .prepare_proposal_form_entry(
            &submitted,
            "household-details",
            input.as_object().unwrap(),
            &blocked,
        )
        .unwrap();
    assert!(matches!(
        client
            .settle_proposal_receipt(&get, &late, &blocked)
            .await
            .unwrap()
            .value,
        registry_breg_client::BRegProposalSettlement::Prevented
    ));
    assert!(client.execute_proposal(&late).await.is_err());
    let attempt = client
        .prepare_proposal_form_entry(
            &submitted,
            "household-details",
            input.as_object().unwrap(),
            &key("first-form"),
        )
        .unwrap();
    let added = client.execute_proposal(&attempt).await.unwrap();
    for result in [
        client
            .observe_proposal_receipt(&get, &attempt, &key("first-form"))
            .await,
        client
            .settle_proposal_receipt(&get, &attempt, &key("first-form"))
            .await,
    ] {
        let registry_breg_client::BRegProposalSettlement::Committed(held) = result.unwrap().value
        else {
            panic!("missing form receipt");
        };
        assert_eq!(held.form_entry_id(), added.value.form_entry_id());
    }
    let next = added.metadata.etag().unwrap().as_str().to_owned();
    assert_ne!(next, etag);
    assert!(added.value.form_entry_id().is_some());
    let added = serde_json::to_value(added.value).unwrap();
    assert_eq!(added["submissionVersion"], before["submissionVersion"]);
    assert_eq!(added["effectDigest"], before["effectDigest"]);
    assert!(added["revision"].as_u64().unwrap() > before["revision"].as_u64().unwrap());
    let form = &added["additionalForms"]["household-details"];
    assert_eq!(form["maximumCount"], 1);
    assert_eq!(form["items"].as_array().unwrap().len(), 1);
    assert_eq!(form["items"][0]["input"], input);
    let entry = uuid::Uuid::parse_str(form["items"][0]["id"].as_str().unwrap()).unwrap();
    assert_eq!(
        form["links"]["add"]["availability"]["reason"],
        "limit-reached"
    );

    let replay = add(Some(etag), "first-form", input.clone()).await.unwrap();
    assert_eq!(replay.status(), 200);
    assert_eq!(replay.headers()["etag"], next);
    assert_eq!(
        replay.bytes().await.unwrap().as_ref(),
        registry_platform_canonical_json::canonicalize_json(&added).unwrap()
    );
    for (fence, key, input, status, code) in [
        (
            etag,
            "first-form",
            json!({"householdSize":5}),
            409,
            "idempotency.key-reused",
        ),
        (
            etag,
            "stale-form",
            input.clone(),
            412,
            "precondition.failed",
        ),
        (
            &next,
            "excess-form",
            input.clone(),
            409,
            "proposal.form-limit-reached",
        ),
    ] {
        let response = add(Some(fence), key, input).await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], code);
    }

    let rows = fixture.database.admin.query(
        "SELECT entry_id, input, contract_digest FROM registry_internal.registry_proposal_form_entries",
        &[],
    ).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, uuid::Uuid>(0), entry);
    assert_eq!(rows[0].get::<_, Value>(1), input);
    registry_review_client::ContentDigest::parse(&rows[0].get::<_, String>(2)).unwrap();

    let client = &fixture.http.client;
    let current = client.read_proposal(&submitted).await.unwrap().value;
    let current_value = serde_json::to_value(&current).unwrap();
    assert_eq!(
        current_value["additionalForms"]["household-details"]["items"],
        form["items"]
    );
    let cancelled = client
        .execute_proposal(
            &client
                .prepare_proposal(&current, "cancel", json!({}), &key("after-form-cancel"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let cancelled = serde_json::to_value(cancelled).unwrap();
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(
        cancelled["additionalForms"]["household-details"]["items"],
        form["items"]
    );
    fixture.finish().await;
}

/// A plan counts the open Proposals whose additional form entry the package
/// asks for in another form. They continue, so nobody has to accept a block.
#[tokio::test]
async fn a_changed_additional_form_is_counted_and_blocks_nothing() {
    use registry_breg::open_work_report::{
        blocked_open_work, open_proposal_impacts, OpenImportRunImpact,
    };
    let mut source = addition_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["additionalForms"] = json!({
        "household-details":{
            "maximumCount":2,
            "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]
        }
    });
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["readableForms"] = json!(["household-details"]);
    grant["writableForms"] = json!(["household-details"]);
    let fixture = authority::with_source(source.clone()).await;
    let with_entry = submitted_addition_proposal(&fixture, "form-changed").await;
    fixture
        .http
        .client
        .add_proposal_form_entry(
            &with_entry,
            "household-details",
            json!({"householdSize":4}).as_object().unwrap(),
            &key("form-changed-entry"),
        )
        .await
        .unwrap();
    submitted_addition_proposal(&fixture, "form-changed-no-entry").await;
    let baseline = registry_breg::package::CompiledRegistryMigrationBaseline::from_compiled(
        &fixture.identity.package_digest,
        &fixture.registry,
    );
    let changed = |pointer: &str, value: Value| {
        let mut source = source.clone();
        *source
            .pointer_mut(&format!(
                "/actions/correct-name/execution/proposal/additionalForms/household-details/{pointer}"
            ))
            .unwrap() = value;
        compile(source)
    };
    for (name, candidate, expected) in [
        ("the same form", compile(source.clone()), 0),
        (
            "a form that admits more entries",
            changed("maximumCount", json!(3)),
            0,
        ),
        (
            "a form that asks another question",
            changed("inputs/0/type", json!("boolean")),
            1,
        ),
    ] {
        let impacts = open_proposal_impacts(
            &fixture.database.admin,
            &candidate,
            Some(&baseline),
            &fixture.identity,
            &registry_breg::proposal_retention::OpenWorkStatements::new(),
        )
        .await
        .unwrap();
        let counted: u64 = impacts
            .iter()
            .map(|impact| impact.additional_forms_changed)
            .sum();
        assert_eq!(counted, expected, "{name}: {impacts:?}");
        assert_eq!(
            blocked_open_work(&impacts, &OpenImportRunImpact::default()),
            0,
            "{name}: {impacts:?}"
        );
    }
    fixture.finish().await;
}

/// A source whose clerk writes one form it cannot read and reads another it
/// cannot write, so each grant key is tested on its own.
pub(super) fn split_form_source() -> Value {
    let mut source = addition_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["additionalForms"] = json!({
        "household-details":{
            "maximumCount":2,
            "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]
        },
        "housing-details":{
            "maximumCount":2,
            "inputs":[{"id":"rented","type":"boolean","required":true,"classification":"restricted"}]
        }
    });
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["writableForms"] = json!(["household-details"]);
    grant["readableForms"] = json!(["housing-details"]);
    source
}

async fn add_form(
    base: &str,
    id: &str,
    form: &str,
    etag: &str,
    key: &str,
    input: Value,
) -> reqwest::Response {
    registry_platform_httputil::reqwest_client()
        .post(format!(
            "{base}/v1/proposals/{id}/additional-forms/{form}?accessProfile=clerk"
        ))
        .header("if-match", etag)
        .header("idempotency-key", key)
        .json(&json!({ "input": input }))
        .send()
        .await
        .unwrap()
}

/// Only `writableForms` admits a write and only `readableForms` serves the
/// entries; a caller who is not the Proposal's party learns nothing.
#[tokio::test]
async fn form_entries_need_their_own_write_and_read_grants() {
    let fixture = authority::with_source(split_form_source()).await;
    let submitted = submitted_addition_proposal(&fixture, "split-forms").await;
    let before = serde_json::to_value(&submitted).unwrap();
    let etag = before["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap()
        .to_owned();
    let base = fixture.http.base_url.clone();

    let refused = add_form(
        &base,
        submitted.id(),
        "housing-details",
        &etag,
        "unwritable-form",
        json!({"rented":true}),
    )
    .await;
    assert_eq!(refused.status(), 403);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["code"],
        "profile.not-authorized"
    );

    let stranger = fixture.client_for(claims("stranger", "zone-a")).await;
    let concealed = add_form(
        &stranger.base_url,
        submitted.id(),
        "household-details",
        &etag,
        "stranger-form",
        json!({"householdSize":3}),
    )
    .await;
    assert_eq!(concealed.status(), 404);
    // The owner outside the Proposal's row boundary is concealed too.
    let moved = fixture.client_for(claims("author", "zone-b")).await;
    let hidden = add_form(
        &moved.base_url,
        submitted.id(),
        "household-details",
        &etag,
        "hidden-form",
        json!({"householdSize":3}),
    )
    .await;
    assert_eq!(hidden.status(), 404);
    assert_eq!(
        hidden.json::<Value>().await.unwrap()["code"],
        "resource.not-found"
    );
    // A malformed Proposal ID is concealed like an unknown one.
    let malformed = add_form(
        &base,
        "not-a-proposal",
        "household-details",
        &etag,
        "malformed-form",
        json!({"householdSize":3}),
    )
    .await;
    assert_eq!(malformed.status(), 404);
    assert_eq!(
        malformed.json::<Value>().await.unwrap()["code"],
        "resource.not-found"
    );

    let added = add_form(
        &base,
        submitted.id(),
        "household-details",
        &etag,
        "unreadable-form",
        json!({"householdSize":3}),
    )
    .await;
    assert_eq!(added.status(), 200);
    let added: Value = added.json().await.unwrap();
    assert!(added["formEntryId"].is_string(), "{added}");
    let current = fixture
        .http
        .client
        .read_proposal(&submitted)
        .await
        .unwrap()
        .value;
    for document in [added, serde_json::to_value(&current).unwrap()] {
        let forms = &document["additionalForms"];
        assert!(
            forms["household-details"].get("items").is_none(),
            "an unreadable form served its entries: {forms}"
        );
        assert_eq!(forms["housing-details"]["items"], json!([]), "{forms}");
        assert!(
            !document.to_string().contains("householdSize"),
            "{document}"
        );
    }
    let rows: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_form_entries",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1);
    fixture.finish().await;
}

/// A form entry joins an open review only: once the review is decided, or
/// the submission is revised, the add route refuses the current ETag.
#[tokio::test]
async fn form_entries_refuse_a_decided_review_and_a_revised_submission() {
    for state in ["approved", "revised"] {
        let review = std::sync::Arc::new(LocalReview {
            calls: 0.into(),
            mode: 0.into(),
            result_id: uuid::Uuid::new_v4(),
        });
        let injected = review.clone();
        let fixture = client_http::ClientFixture::start_with_mutations(
            compile(split_form_source()),
            claims("author", "zone-a"),
            move |mutations| {
                mutations.with_proposal_review_substitute_for_test(local_review_binding(), injected)
            },
        )
        .await;
        let client = &fixture.http.client;
        let mut current = submitted_addition_proposal(&fixture, &format!("{state}-form")).await;
        if state == "approved" {
            retain_queue_review(
                &fixture,
                &current,
                &review,
                registry_review_client::ReviewResultStatus::Approved,
                false,
                true,
            )
            .await;
        } else {
            current = client
                .execute_proposal(
                    &client
                        .prepare_proposal(
                            &current,
                            "revise",
                            json!({}),
                            &key(&format!("{state}-form-revise")),
                        )
                        .unwrap(),
                )
                .await
                .unwrap()
                .value;
        }
        let (status, headers, document) = {
            let response = registry_platform_httputil::reqwest_client()
                .get(format!(
                    "{}/v1/proposals/{}?accessProfile=clerk",
                    fixture.http.base_url,
                    current.id()
                ))
                .send()
                .await
                .unwrap();
            (
                response.status(),
                response.headers().clone(),
                response.json::<Value>().await.unwrap(),
            )
        };
        assert_eq!(status, 200, "{state}");
        if state == "approved" {
            assert_waits_for_the_application(
                &document,
                &document["additionalForms"]["household-details"]["links"]["add"],
                state,
            );
        }
        let etag = headers["etag"].to_str().unwrap().to_owned();
        let refused = add_form(
            &fixture.http.base_url,
            current.id(),
            "household-details",
            &etag,
            &format!("{state}-form-refused"),
            json!({"householdSize":2}),
        )
        .await;
        assert_eq!(refused.status(), 412, "{state}");
        assert_eq!(
            refused.json::<Value>().await.unwrap()["code"],
            "precondition.failed",
            "{state}"
        );
        let rows: i64 = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_form_entries",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(rows, 0, "{state}");
        fixture.finish().await;
    }
}

/// The submission waits for its application, so a closed add link sends the
/// caller to refresh, never to a Revise the same document refuses.
fn assert_waits_for_the_application(document: &Value, add: &Value, why: &str) {
    for link in [add, &document["links"]["revise"]] {
        let availability = &link["availability"];
        assert_eq!(availability["available"], false, "{why}: {link}");
        assert_eq!(
            availability["reason"], "application-pending",
            "{why}: {link}"
        );
        assert_eq!(availability["recovery"], "refresh", "{why}: {link}");
    }
}

#[tokio::test]
async fn proposal_settlement_binds_addition_bytes_without_staging_a_second_upload() {
    use registry_breg_client::BRegProposalSettlement as Settlement;
    let fixture = fixture().await;
    let client = &fixture.http.client;
    let proposal = submitted_addition_proposal(&fixture, "upload-proof").await;
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let attempt = |bytes: &[u8], name: &str| {
        client
            .prepare_proposal_addition(&proposal, "other", "text/plain", bytes, &key(name))
            .unwrap()
    };
    let first = attempt(b"original", "upload");
    let late = attempt(b"other", "upload-block");
    assert!(!first.as_bytes().windows(8).any(|s| s == b"original"));
    assert!(matches!(
        client
            .observe_proposal_receipt(&get, &first, &key("upload"))
            .await
            .unwrap()
            .value,
        Settlement::Absent
    ));
    assert!(matches!(
        client
            .settle_proposal_receipt(&get, &late, &key("upload-block"))
            .await
            .unwrap()
            .value,
        Settlement::Prevented
    ));
    assert!(client
        .add_proposal_addition(
            &proposal,
            "other",
            "text/plain",
            b"other",
            &key("upload-block")
        )
        .await
        .is_err());
    let committed = client
        .add_proposal_addition(
            &proposal,
            "other",
            "text/plain",
            b"original",
            &key("upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(client
        .settle_proposal_receipt(&get, &attempt(b"changed", "upload"), &key("upload"))
        .await
        .is_err());
    for result in [
        client
            .observe_proposal_receipt(&get, &first, &key("upload"))
            .await,
        client
            .settle_proposal_receipt(&get, &first, &key("upload"))
            .await,
    ] {
        let Settlement::Committed(held) = result.unwrap().value else {
            panic!("missing addition receipt");
        };
        assert_eq!(held.revision(), committed.revision());
    }
    let final_read = client.read_proposal(&proposal).await.unwrap().value;
    assert_eq!(final_read.addition_slot("other").unwrap().items().len(), 1);
    fixture.finish().await;
}
