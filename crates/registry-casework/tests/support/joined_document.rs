// SPDX-License-Identifier: Apache-2.0
//! One uploaded file from the applicant's slot to the Casework reviewer, over
//! two review rounds of one Proposal.
//!
//! Casework shows the reviewer the frozen file's description and link. BReg
//! alone serves the bytes, under the reviewer's own BReg token.

use super::compared_submission::run_review_authority_until;
use super::*;
use registry_breg::{
    attachment_storage::AttachmentStorage,
    attachment_verification_worker::AttachmentVerificationWorker, postgres::RegistryLockKey,
    runtime_config::parse_runtime_config,
};
use registry_breg_client::BRegProposalStatus;
use registry_platform_audit::AuditProfile;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use std::time::Duration;
use wiremock::{
    matchers::{header, method, path},
    Mock, MockServer, ResponseTemplate,
};

const ACTION: &str = "correct-address";
const SLOT: &str = "supporting-document";
const AUTHOR: &str = "facility-correction-author";
const REVIEWER: &str = "proposal-reviewer";
const PDF: &str = "application/pdf";
const FIRST: &[u8] = b"%PDF-1.4\nsynthetic unsigned survey\n%%EOF\n";
const REPLACEMENT: &[u8] = b"%PDF-1.4\nsynthetic title deed, signed by the council\n%%EOF\n";

/// A synthetic content checker that approves every file, and BReg's binding to
/// it as an operator's runtime configuration activates it.
async fn content_checker() -> (MockServer, AttachmentVerification) {
    let checker = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/verify"))
        .and(header("authorization", "Bearer synthetic-checker"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"verdict":"approved"})))
        .mount(&checker)
        .await;
    let secrets = tempfile::tempdir().unwrap();
    let credential = secrets.path().join("checker");
    fs::write(&credential, "synthetic-checker").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let runtime = include_str!("../../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", secrets.path().to_str().unwrap());
    let runtime = format!(
        "{runtime}\nattachmentVerification:\n  type: http\n  url: {}/verify\n  policyId: synthetic-policy\n  authorizationRef: secret:file/checker\n",
        checker.uri()
    );
    let verification = parse_runtime_config(
        &runtime,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .unwrap()
    .activate_attachment_verification()
    .unwrap();
    (checker, verification)
}

fn sha256(bytes: &[u8]) -> String {
    ContentDigest::for_bytes(bytes)
        .as_str()
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned()
}

/// The applicant's view of the slot, as BReg served it.
fn slot_of(proposal: &BRegProposal) -> Value {
    serde_json::to_value(proposal).unwrap()["attachments"][SLOT].clone()
}

async fn assert_refused(request: reqwest::RequestBuilder, status: StatusCode, code: &str) {
    let response = request.send().await.unwrap();
    let answered = response.status();
    let problem: Value = response.json().await.unwrap();
    assert_eq!(answered, status, "{problem}");
    assert_eq!(problem["code"], code, "{problem}");
}

fn read_context(
    journey: &CurrentSourceJourney,
    tokens: &(String, String),
    task_id: &str,
) -> reqwest::RequestBuilder {
    registry_platform_httputil::reqwest_client()
        .get(
            journey
                .casework_url
                .join(&format!("v1/review-tasks/{task_id}/context"))
                .unwrap(),
        )
        .bearer_auth(&tokens.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", tokens.1),
        )
        .header("registry-source-profile", REVIEWER)
}

/// Open the task's file as the reviewer: Casework describes the file frozen in
/// `submission`, and its link serves exactly `bytes`. Returns that link.
async fn open_file(
    journey: &CurrentSourceJourney,
    reviewer: &(String, String),
    task: &Value,
    submission: &BRegProposal,
    document_type: &str,
    bytes: &[u8],
) -> Url {
    let version = submission.submission_version();
    let subject = json!({"source":SOURCE,"type":"proposal","id":submission.id(),
        "version":version.to_string(),"digest":submission.effect_digest().unwrap()});
    assert_eq!(task["subject"], subject, "{task}");
    let response = read_context(journey, reviewer, task["taskId"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let context: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(context["subject"], subject, "{context}");
    let mut document = context["context"]["projection"]["display"]["supportingDocument"].clone();
    let link = document
        .as_object_mut()
        .expect("the reviewer sees the uploaded file")
        .remove("download")
        .unwrap();
    assert_eq!(
        document,
        json!({"type":"document","slotId":SLOT,"sha256":sha256(bytes),"contentType":PDF,
            "byteSize":bytes.len(),"documentType":document_type})
    );
    assert_eq!(link["accessProfile"], REVIEWER);
    let location = link["path"].as_str().unwrap();
    assert!(
        location.starts_with(&format!(
            "/v1/proposals/{}/attachments/{SLOT}?submissionVersion={version}&",
            submission.id()
        )),
        "{location}"
    );
    let mut url = journey.breg_url.join(location).unwrap();
    url.query_pairs_mut().append_pair("accessProfile", REVIEWER);
    let opened = registry_platform_httputil::reqwest_client()
        .get(url.clone())
        .bearer_auth(&reviewer.1)
        .send()
        .await
        .unwrap();
    assert_eq!(opened.status(), StatusCode::OK);
    assert_eq!(opened.headers()["content-type"], PDF);
    assert_eq!(opened.bytes().await.unwrap().as_ref(), bytes);
    url
}

/// A supervisor gives the task to a colleague who has no BReg review grant.
/// Holding it opens nothing, and the colleague hands it back.
async fn holding_the_task_opens_no_file(
    journey: &CurrentSourceJourney,
    supervisor: &(String, String),
    task: &Value,
    file: &Url,
) {
    let http = registry_platform_httputil::reqwest_client();
    let task_id = task["taskId"].as_str().unwrap();
    let task_url = |operation: &str| {
        journey
            .casework_url
            .join(&format!("v1/review-tasks/{task_id}/{operation}"))
            .unwrap()
    };
    let assigned = http
        .post(task_url("assign"))
        .bearer_auth(&supervisor.0)
        .query(&[("accessProfile", "supervisor")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", supervisor.1),
        )
        .header("registry-source-profile", REVIEWER)
        .header(
            "if-match",
            format!("\"{}\"", task["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "joined-assign")
        .json(&json!({"assignee":{"issuer":journey.idp.issuer(),"subject":"reviewer-two"}}))
        .send()
        .await
        .unwrap();
    let status = assigned.status();
    let assigned: Value = assigned.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{assigned}");
    assert_eq!(
        assigned["state"]["held"]["holder"]["subject"], "reviewer-two",
        "{assigned}"
    );

    let holder = (
        journey.human("reviewer-two", "casework:staff").0,
        minted(
            &journey.idp,
            json!(BREG_AUDIENCE),
            "reviewer-two",
            "casework-human",
            "registry:other",
            "human",
            Some("facility-review"),
        ),
    );
    assert_refused(
        http.get(file.clone()).bearer_auth(&holder.1),
        StatusCode::FORBIDDEN,
        "profile.not-authorized",
    )
    .await;
    assert_refused(
        read_context(journey, &holder, task_id),
        StatusCode::NOT_FOUND,
        "request.not-found",
    )
    .await;

    let released = http
        .post(task_url("release"))
        .bearer_auth(&holder.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "if-match",
            format!("\"{}\"", assigned["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "joined-release")
        .send()
        .await
        .unwrap();
    let status = released.status();
    let released: Value = released.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{released}");
    assert_eq!(released["state"], "open", "{released}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_reviewer_opens_only_the_file_frozen_in_the_submission_under_review() {
    let (checker, verification) = content_checker().await;
    let mut source = canonical_source();
    source["actions"][ACTION]["execution"]["proposal"]["attachments"][0]["documentTypes"] = json!([
        {"id":"survey-report","label":"Survey report"},
        {"id":"title-deed","label":"Title deed"}
    ]);
    let journey = start_current_source_with(
        source,
        ACTION,
        ApprovalPattern::SingleReviewer,
        BTreeMap::new(),
        verification.clone(),
    )
    .await;
    let fixture = &journey.fixture;
    let (audit, _) = registry_breg::audit::test_support::capturing(
        AuditProfile::production_from_secret_bytes(vec![0x63; 32].into()).unwrap(),
    );
    let content_check = AttachmentVerificationWorker::new(
        fixture.pool.clone(),
        fixture.identity.clone(),
        RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit,
        AttachmentStorage::Database,
        verification,
    );
    let http = registry_platform_httputil::reqwest_client();
    let author = author_client(&journey.breg_url, &journey.idp);
    let applicant = author_token(&journey.idp, "facility-author");
    let (_, draft) = start_draft(fixture, &journey.breg_url, &journey.idp, 27).await;
    let proposal_id = Uuid::parse_str(draft.id()).unwrap();
    let proposal_url = journey
        .breg_url
        .join(&format!("v1/proposals/{proposal_id}"))
        .unwrap();
    let slot_url = |slot: &str| {
        journey
            .breg_url
            .join(&format!("v1/proposals/{proposal_id}/attachments/{slot}"))
            .unwrap()
    };

    // The applicant's own precondition is sent each time, so the slot name and
    // the caller are what BReg refuses.
    let other_applicant = author_token(&journey.idp, "other-applicant");
    for (token, slot, attempt) in [
        (&applicant, "supporting-documents", "joined-wrong-slot"),
        (&other_applicant, SLOT, "joined-other-applicant"),
    ] {
        assert_refused(
            http.patch(slot_url(slot))
                .bearer_auth(token)
                .query(&[("accessProfile", AUTHOR)])
                .header(
                    "if-match",
                    slot_of(&draft)["links"]["upload"]["ifMatch"]
                        .as_str()
                        .unwrap(),
                )
                .header("idempotency-key", attempt)
                .header("content-type", PDF)
                .header("registry-document-type", "survey-report")
                .body(FIRST),
            StatusCode::NOT_FOUND,
            "resource.not-found",
        )
        .await;
    }
    let stored = fixture
        .database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_proposal_attachments),
                    (SELECT count(*) FROM registry_internal.registry_attachment_blobs)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((stored.get::<_, i64>(0), stored.get::<_, i64>(1)), (0, 0));

    // An uploaded file waits for the content check before anyone reads it.
    let read_own = |version: &str| {
        http.get(slot_url(SLOT))
            .bearer_auth(&applicant)
            .query(&[("accessProfile", AUTHOR), ("submissionVersion", version)])
    };
    let uploaded = author
        .upload_typed_proposal_attachment(
            &draft,
            SLOT,
            Some("survey-report"),
            PDF,
            FIRST,
            &key("joined-upload"),
        )
        .await
        .unwrap()
        .value;
    let slot = slot_of(&uploaded);
    assert_eq!(slot["value"]["sha256"], sha256(FIRST));
    assert_eq!(slot["value"]["verificationStatus"], "pending");
    assert!(slot["links"].get("download").is_none(), "{slot}");
    assert_refused(read_own("1"), StatusCode::NOT_FOUND, "resource.not-found").await;
    assert!(content_check.run_once().await.unwrap());
    let checked = author.read_proposal(&uploaded).await.unwrap().value;
    assert_eq!(slot_of(&checked)["value"]["verificationStatus"], "approved");
    let own = read_own("1").send().await.unwrap();
    assert_eq!(own.status(), StatusCode::OK);
    assert_eq!(own.bytes().await.unwrap().as_ref(), FIRST);

    let submit = author
        .prepare_proposal(&checked, "submit", json!({}), &key("joined-submit"))
        .unwrap();
    let first = author.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(first.submission_version(), 1);
    run_review_authority_until(&journey, &first, 1, ("accepted", None)).await;
    let reviewer = journey.human("reviewer-one", "casework:staff");
    let tasks = pattern_tasks(&journey.casework_url, &reviewer, "staff", "reviews").await;
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    let first_task = tasks[0].clone();
    let first_file = open_file(
        &journey,
        &reviewer,
        &first_task,
        &first,
        "survey-report",
        FIRST,
    )
    .await;

    // The reviewer's BReg grant covers the review context. It opens neither the
    // full Proposal nor the file outside that context.
    for request in [
        http.get(proposal_url).query(&[("accessProfile", REVIEWER)]),
        http.get(slot_url(SLOT))
            .query(&[("accessProfile", REVIEWER), ("submissionVersion", "1")]),
    ] {
        assert_refused(
            request.bearer_auth(&reviewer.1),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        )
        .await;
    }
    journey
        .admin
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('reviewers',$1,'supervisor-one','supervisor')",
            &[&journey.idp.issuer()],
        )
        .await
        .unwrap();
    let supervisor = journey.human("supervisor-one", "casework:supervisor");
    holding_the_task_opens_no_file(&journey, &supervisor, &first_task, &first_file).await;

    // The reviewer asks for changes, and the applicant replaces the file.
    let tasks = pattern_tasks(&journey.casework_url, &reviewer, "staff", "reviews").await;
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    assert_eq!(tasks[0]["taskId"], first_task["taskId"]);
    pattern_decide(
        &journey.casework_url,
        &reviewer,
        "staff",
        &tasks[0],
        "joined-return",
        json!({"type":"changes-requested","outcome":"changes-requested",
            "reason":"Attach the signed title deed"}),
    )
    .await;
    let changes_requested = Some("changes-requested");
    run_review_authority_until(&journey, &first, 1, ("accepted", changes_requested)).await;
    let returned = author.read_proposal(&first).await.unwrap().value;
    assert_eq!(returned.status(), Some(BRegProposalStatus::AwaitingParty));
    let revise = author
        .prepare_proposal(&returned, "revise", json!({}), &key("joined-revise"))
        .unwrap();
    let revised = author.execute_proposal(&revise).await.unwrap().value;
    run_review_authority_until(&journey, &first, 1, ("cancelled", changes_requested)).await;
    let carried = &slot_of(&revised)["value"];
    assert_eq!(carried["submissionVersion"], 2, "{carried}");
    assert_eq!(carried["sha256"], sha256(FIRST), "{carried}");
    let replaced = author
        .upload_typed_proposal_attachment(
            &revised,
            SLOT,
            Some("title-deed"),
            PDF,
            REPLACEMENT,
            &key("joined-replace"),
        )
        .await
        .unwrap()
        .value;
    assert!(content_check.run_once().await.unwrap());
    let replaced = author.read_proposal(&replaced).await.unwrap().value;
    let submit = author
        .prepare_proposal(&replaced, "submit", json!({}), &key("joined-resubmit"))
        .unwrap();
    let second = author.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(second.id(), first.id());
    assert_eq!(second.submission_version(), 2);
    assert_ne!(second.effect_digest(), first.effect_digest());
    run_review_authority_until(&journey, &second, 2, ("accepted", None)).await;

    // Casework reviews each submission as its own request. Both name the one
    // Proposal and its first submission, and only the later one is open.
    let tasks = pattern_tasks(&journey.casework_url, &reviewer, "staff", "reviews").await;
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    let second_task = &tasks[0];
    assert_ne!(second_task["taskId"], first_task["taskId"]);
    assert!(first_task["firstSubmittedAt"].is_string(), "{first_task}");
    assert_eq!(
        second_task["firstSubmittedAt"],
        first_task["firstSubmittedAt"]
    );
    let rounds = journey
        .admin
        .query(
            "SELECT subject_id,subject_version,lifecycle FROM casework_review_requests
             ORDER BY subject_version",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect::<Vec<(String, String, String)>>();
    assert_eq!(
        rounds,
        [("1", "changes-requested"), ("2", "reviewing")].map(|(version, lifecycle)| (
            first.id().to_owned(),
            version.to_owned(),
            lifecycle.to_owned()
        ))
    );
    let second_file = open_file(
        &journey,
        &reviewer,
        second_task,
        &second,
        "title-deed",
        REPLACEMENT,
    )
    .await;

    // No route serves the replaced file: not its saved link, not the current
    // link naming version 1, not the returned task, and not the applicant's
    // own download.
    let earlier_version = second_file
        .as_str()
        .replace("submissionVersion=2", "submissionVersion=1");
    for request in [
        http.get(first_file).bearer_auth(&reviewer.1),
        http.get(earlier_version).bearer_auth(&reviewer.1),
        read_own("1"),
    ] {
        assert_refused(request, StatusCode::NOT_FOUND, "resource.not-found").await;
    }
    assert_refused(
        read_context(&journey, &reviewer, first_task["taskId"].as_str().unwrap()),
        StatusCode::NOT_FOUND,
        "request.not-found",
    )
    .await;

    // BReg still holds the earlier submission's own file unchanged.
    let held = fixture
        .database
        .admin
        .query(
            "SELECT file.submission_version,file.document_type,file.sha256,blob.content
               FROM registry_internal.registry_proposal_attachments file
               JOIN registry_internal.registry_attachment_blobs blob USING (sha256)
              WHERE file.proposal_id=$1 AND file.slot_id=$2 AND file.erased_at IS NULL
              ORDER BY file.submission_version",
            &[&proposal_id, &SLOT],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect::<Vec<(i64, String, String, Vec<u8>)>>();
    assert_eq!(
        held,
        [(1, "survey-report", FIRST), (2, "title-deed", REPLACEMENT)].map(
            |(version, document_type, bytes)| (
                version,
                document_type.to_owned(),
                sha256(bytes),
                bytes.to_vec()
            )
        )
    );
    let checked = checker.received_requests().await.unwrap();
    assert_eq!(
        checked
            .iter()
            .map(|request| request.body.as_slice())
            .collect::<Vec<_>>(),
        [FIRST, REPLACEMENT]
    );
    journey.finish().await;
}
