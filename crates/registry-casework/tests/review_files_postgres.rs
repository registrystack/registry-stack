// SPDX-License-Identifier: Apache-2.0
//! The file a review result names, over the real router, real tokens and real
//! PostgreSQL: who may attach, settle with and open it, what every failure
//! leaves behind, and when it is removed. The case is the maintained
//! `laboratory-report` example.
#![cfg(feature = "postgres-test")]

#[path = "support/document_store.rs"]
mod document_store;

#[path = "support/office_exchanges.rs"]
mod office_exchanges;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use document_store::{digest, FakeDocuments};
use futures::StreamExt as _;
use registry_casework::{
    router, ActivationCandidate, ActivationError, ApplyRequest, AuditCapture, CaseworkAudit,
    CaseworkAuthenticator, CaseworkIssuerVerifier, CaseworkService, DatabaseConfig, HttpState,
    PostgresStore,
};
use registry_casework_core::{
    ActorContext, CaseworkActsAs, CaseworkProject, HolidaySetDocument, IssuerPrincipal,
    REVIEW_VALIDATION_PATH_HEADER, VALIDATION_PATH_HEADER, VALIDATION_REASON_HEADER,
};
use registry_platform_config::{
    DatabaseTransport, DeclaredPosture, Gated, Posture, PostureReport, PostureSource,
    SecretProvider, SecretResolver,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, oidc_verifier_config, sign_compact_jwt_with_key,
    CapturedDiagnosticLogs, MockIdp, ReservedPort,
};
use serde_json::{json, Value};
use tokio_postgres::NoTls;
use tower::ServiceExt as _;
use tracing::instrument::WithSubscriber as _;
use uuid::Uuid;

const AUDIENCE: &str = "urn:test:casework-files";
const CLIENT: &str = "files-test";
const PROJECT: &str =
    include_str!("../../../products/casework/examples/laboratory-report/casework.yaml");
const REPORT: &[u8] = b"%PDF-1.7 synthetic seed test report";
const OTHER_REPORT: &[u8] = b"%PDF-1.7 another synthetic report";

/// The example, with a second requester that is trusted for the same policies.
/// Its second policy also shows two properties that no marker declares a file.
fn project(issuer: &str) -> CaseworkProject {
    let example = CaseworkProject::from_slice(PROJECT.as_bytes()).expect("the example parses");
    let mut value = serde_json::to_value(&example).unwrap();
    value["trustedProducers"]["requester"]["issuer"] = json!(issuer);
    let mut other = value["trustedProducers"]["requester"].clone();
    other["subject"] = json!("other-requester");
    value["trustedProducers"]["other-requester"] = other;
    let shown = &mut value["reviewPolicies"]["certify-seed-lots"]["displaySchema"]["properties"];
    shown["remarks"] = json!({"type": "string", "maxLength": 2000});
    let text = json!({"type": "string", "maxLength": 200});
    shown["unmarked"] = json!({"type": "object", "additionalProperties": false, "properties": {
        "documentId": text, "versionId": text, "digest": text, "mediaType": text,
        "byteSize": {"type": "integer"}}});
    let project = CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
    project.check().expect("the example is valid");
    project
}

struct Answer {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}
impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("a JSON body: {}", String::from_utf8_lossy(&self.body)))
    }
    #[track_caller]
    fn ok(self) -> Self {
        assert!(
            self.status.is_success(),
            "{}: {}",
            self.status,
            String::from_utf8_lossy(&self.body)
        );
        self
    }
    #[track_caller]
    fn refused(&self, status: u16, code: &str) {
        let problem = self.json();
        assert_eq!(
            (self.status.as_u16(), problem["code"].as_str()),
            (status, Some(code)),
            "{problem}"
        );
    }
}

struct Fixture {
    idp: MockIdp,
    app: axum::Router,
    service: CaseworkService,
    store: PostgresStore,
    project: CaseworkProject,
    documents: FakeDocuments,
    audit: AuditCapture,
    db: tokio_postgres::Client,
    database_url: String,
}

impl Fixture {
    async fn new() -> Self {
        let base = std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
            .expect("CASEWORK_REVIEW_TEST_DATABASE_URL names a disposable database");
        let schema = format!("review_files_{}", Uuid::new_v4().simple());
        let (admin, connection) = tokio_postgres::connect(&base, NoTls).await.unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        let separator = if base.contains('?') { '&' } else { '?' };
        let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
        let variable = format!("CASEWORK_FILES_{}", Uuid::new_v4().simple()).to_uppercase();
        std::env::set_var(&variable, &scoped);
        let secrets = SecretResolver::new([SecretProvider::Environment], "/private/tmp").unwrap();
        let config = DatabaseConfig {
            runtime_url_ref: format!("secret:env/{variable}"),
            migration_url_ref: format!("secret:env/{variable}"),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let (audit, capture) = CaseworkAudit::capture();
        PostgresStore::connect_migration(&config, &secrets, None)
            .unwrap()
            .with_audit(audit.clone())
            .migrate()
            .await
            .unwrap();
        let store = PostgresStore::connect_runtime(&config, &secrets, None)
            .unwrap()
            .with_audit(audit);
        let (db, connection) = tokio_postgres::connect(&scoped, NoTls).await.unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        let idp = MockIdp::start().await;
        db.batch_execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('laboratory',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('laboratory','laboratory',1);
             INSERT INTO casework_teams(team_id,revision) VALUES('certification',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('certification','certification',1);",
        )
        .await
        .unwrap();
        for (team, subject, kind) in [
            ("laboratory", "analyst", "staff"),
            ("laboratory", "colleague", "staff"),
            ("laboratory", "lead", "supervisor"),
            ("certification", "officer", "staff"),
            ("certification", "second-officer", "staff"),
            ("certification", "lead", "supervisor"),
        ] {
            db.execute(
                "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
                 VALUES($1,$2,$3,$4)",
                &[&team, &idp.issuer(), &subject, &kind],
            )
            .await
            .unwrap();
        }
        let project = project(&idp.issuer());
        let documents = FakeDocuments::default();
        let service = CaseworkService::new(store.clone(), project.clone(), [])
            .unwrap()
            .with_document_store(Some(documents.connect().await));
        let app = Self::router(&idp, &service, &project);
        Self {
            idp,
            app,
            service,
            store,
            project,
            documents,
            audit: capture,
            db,
            database_url: scoped,
        }
    }

    fn router(idp: &MockIdp, service: &CaseworkService, project: &CaseworkProject) -> axum::Router {
        let verifier = CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()]),
            keys: Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
            declared: DeclaredKinds::None,
            access_profiles: None,
        };
        router(HttpState {
            posture: PostureReport::new(DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            }),
            service: service.clone(),
            authenticator: Arc::new(
                CaseworkAuthenticator::new(project, vec![verifier]).expect("the issuer set"),
            ),
            project: Arc::new(project.clone()),
        })
    }

    /// The same deployment, started again with the project as it is now.
    async fn restart(&mut self) {
        self.service = CaseworkService::new(self.store.clone(), self.project.clone(), [])
            .unwrap()
            .with_document_store(Some(self.documents.connect().await));
        self.app = Self::router(&self.idp, &self.service, &self.project);
    }

    /// The same deployment, started again without the `documentStore` block.
    fn without_document_store(&mut self) {
        self.service = CaseworkService::new(self.store.clone(), self.project.clone(), []).unwrap();
        self.app = Self::router(&self.idp, &self.service, &self.project);
    }

    fn token(&self, who: &str) -> String {
        let (scope, kind) = match who {
            "requester" | "other-requester" => ("casework:request", "service"),
            "applicant" | "stranger" => ("casework:respond", "human"),
            "lead" => ("casework:supervisor", "human"),
            "officer" | "second-officer" => ("casework:certify", "human"),
            _ => ("casework:staff", "human"),
        };
        self.idp.mint_token(json!({
            "aud": AUDIENCE, "sub": who, "scope": scope, "registry_actor_kind": kind
        }))
    }

    async fn respond(
        &self,
        who: &str,
        method: &str,
        path: &str,
        extra: &[(&str, String)],
        body: Body,
    ) -> axum::response::Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", self.token(who)));
        for (name, value) in extra {
            request = request.header(*name, value);
        }
        self.app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn call(
        &self,
        who: &str,
        method: &str,
        path: &str,
        extra: &[(&str, String)],
        body: Body,
    ) -> Answer {
        let response = self.respond(who, method, path, extra, body).await;
        Answer {
            status: response.status(),
            headers: response.headers().clone(),
            body: to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        }
    }

    async fn get(&self, who: &str, path: &str) -> Answer {
        self.call(who, "GET", path, &[], Body::empty()).await
    }

    async fn send(&self, who: &str, path: &str, revision: Option<i64>, body: Value) -> Answer {
        let mut headers = vec![
            ("content-type", "application/json".to_owned()),
            ("idempotency-key", Uuid::new_v4().to_string()),
        ];
        headers.extend(revision.map(|revision| ("if-match", format!("\"{revision}\""))));
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        self.call(who, "POST", path, &headers, body).await
    }

    /// A case the requester sent, and its task.
    async fn case(&self, reference: &str) -> (Uuid, Uuid) {
        let snapshot = json!({"lot": "lot-0008", "samplingVisit": "visit-2"});
        self.case_from("requester", "seed-tests", reference, snapshot)
            .await
    }

    async fn case_from(
        &self,
        sender: &str,
        policy: &str,
        reference: &str,
        snapshot: Value,
    ) -> (Uuid, Uuid) {
        let accepted = self
            .send(
                sender,
                "/v1/review-requests",
                None,
                json!({
                    "policy": {"id": policy},
                    "subject": subject(reference),
                    "requesterReference": reference,
                    "context": {"mode": "submitted", "snapshot": snapshot}
                }),
            )
            .await
            .ok()
            .json();
        let request: Uuid = serde_json::from_value(accepted["requestId"].clone()).unwrap();
        let task = self
            .db
            .query_one(
                "SELECT task_id FROM casework_review_tasks WHERE request_id=$1",
                &[&request],
            )
            .await
            .unwrap()
            .get(0);
        (request, task)
    }

    async fn revision(&self, task: Uuid) -> i64 {
        self.db
            .query_one(
                "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
                &[&task],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn request_of(&self, task: Uuid) -> Uuid {
        self.db
            .query_one(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn claim(&self, who: &str, task: Uuid) {
        let revision = self.revision(task).await;
        self.send(
            who,
            &format!("/v1/review-tasks/{task}/claim"),
            Some(revision),
            Value::Null,
        )
        .await
        .ok();
    }

    async fn release(&self, who: &str, task: Uuid) {
        let revision = self.revision(task).await;
        self.send(
            who,
            &format!("/v1/review-tasks/{task}/release"),
            Some(revision),
            Value::Null,
        )
        .await
        .ok();
    }

    /// A case the analyst holds.
    async fn held(&self, reference: &str) -> (Uuid, Uuid) {
        let (request, task) = self.case(reference).await;
        self.claim("analyst", task).await;
        (request, task)
    }

    /// A certification case that `sender` sent with `snapshot` and the officer
    /// holds.
    async fn certifying(&self, sender: &str, reference: &str, snapshot: Value) -> (Uuid, Uuid) {
        let (request, task) = self
            .case_from(sender, "certify-seed-lots", reference, snapshot)
            .await;
        self.claim("officer", task).await;
        (request, task)
    }

    async fn attach(&self, who: &str, task: Uuid, bytes: &[u8]) -> Answer {
        self.attach_as(who, task, bytes, "application/pdf", &digest(bytes))
            .await
    }

    async fn attach_as(
        &self,
        who: &str,
        task: Uuid,
        bytes: &[u8],
        media_type: &str,
        digest: &str,
    ) -> Answer {
        self.call(
            who,
            "PUT",
            &format!("/v1/review-tasks/{task}/file"),
            &[
                ("content-type", media_type.to_owned()),
                ("content-length", bytes.len().to_string()),
                ("registry-content-digest", digest.to_owned()),
            ],
            Body::from(bytes.to_vec()),
        )
        .await
    }

    async fn settle(&self, who: &str, task: Uuid, report: &Value) -> Answer {
        let revision = self.revision(task).await;
        self.send(
            who,
            &format!("/v1/review-tasks/{task}/decisions"),
            Some(revision),
            decision(report),
        )
        .await
    }

    async fn could_not_test(&self, task: Uuid) {
        let revision = self.revision(task).await;
        self.send(
            "analyst",
            &format!("/v1/review-tasks/{task}/decisions"),
            Some(revision),
            json!({"decision": {"type": "answer", "outcome": "could-not-test",
                                "publicReason": "The sample arrived damaged."}}),
        )
        .await
        .ok();
    }

    /// How many files are kept and how many removals wait.
    async fn files(&self) -> (i64, i64) {
        let row = self
            .db
            .query_one(
                "SELECT (SELECT count(*) FROM casework_review_files),
                        (SELECT count(*) FROM casework_review_file_erasures)",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    }

    /// Wait for work that goes on without its request.
    async fn files_become(&self, expected: (i64, i64)) {
        for _ in 0..3000 {
            if self.files().await == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.files().await, expected);
    }

    /// Send the report, and leave once the store made the reservation and
    /// before Casework reads the answer.
    async fn leave_during_reservation(&self, task: Uuid) -> Arc<document_store::Pause> {
        let pause = Arc::new(document_store::Pause::default());
        self.documents
            .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));
        tokio::select! {
            _ = self.attach("analyst", task, REPORT) => panic!("the answer is held back"),
            () = pause.reached.notified() => {}
        }
        pause
    }

    /// The openings the audit holds as released. A refused opening leaves a
    /// response without an event.
    fn released(&self) -> Vec<Value> {
        self.audit
            .responses("review-file-opened")
            .into_iter()
            .filter(|record| record["eventId"].is_string())
            .collect()
    }

    /// Make every waiting removal due.
    async fn retry_removals_now(&self) {
        self.db
            .execute(
                "UPDATE casework_review_file_erasures SET next_attempt_at=now()",
                &[],
            )
            .await
            .unwrap();
    }

    /// Add a control a later release invented to the stored policy, which
    /// blocks the case.
    async fn store_unknown_control(&self, request: Uuid) {
        self.db
            .execute(
                "UPDATE casework_review_requests
                    SET policy_snapshot=jsonb_set(policy_snapshot,'{stages,0,excludeColleagues}','true')
                  WHERE request_id=$1",
                &[&request],
            )
            .await
            .unwrap();
    }

    async fn cancel(&self, request: Uuid, reference: &str) {
        self.send(
            "requester",
            &format!("/v1/review-requests/{request}/cancel"),
            None,
            json!({"subject": subject(reference), "reason": "No longer needed"}),
        )
        .await
        .ok();
    }

    async fn expire(&self, request: Uuid) {
        self.db
            .execute(
                "UPDATE casework_review_requests
                    SET terminal_at=now()-interval '2 seconds',
                        result_available_until=now()-interval '1 second'
                  WHERE request_id=$1",
                &[&request],
            )
            .await
            .unwrap();
    }
}

fn subject(reference: &str) -> Value {
    json!({"source": "seed-certification", "type": "seed-lot", "id": reference,
           "version": "1", "digest": digest(reference.as_bytes())})
}

fn decision(report: &Value) -> Value {
    json!({"decision": {"type": "answer", "outcome": "tested", "result": {
        "cleaning": "passed", "germination": "failed", "moisturePercent": 11.5,
        "testedOn": "2026-10-20", "reportNumber": "LAB-0042", "report": report}}})
}

fn document_id(file: &Value) -> Uuid {
    serde_json::from_value(file["documentId"].clone()).unwrap()
}

fn file_path(task: Uuid) -> String {
    format!("/v1/review-tasks/{task}/file")
}

fn content_path(task: Uuid) -> String {
    format!("/v1/review-tasks/{task}/file/content")
}

fn shown_path(task: Uuid) -> String {
    format!("/v1/review-tasks/{task}/context/file")
}

fn result_path(request: Uuid) -> String {
    format!("/v1/review-requests/{request}/result/file")
}

#[tokio::test]
async fn the_requester_opens_the_exact_report_the_laboratory_attached_and_nobody_else_does() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-a").await;
    let attached = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(attached["status"], "ready");
    assert_eq!(attached["file"]["digest"], digest(REPORT));
    assert_eq!(attached["file"]["mediaType"], "application/pdf");
    assert_eq!(attached["file"]["byteSize"], REPORT.len());
    assert_eq!(
        f.get("analyst", &file_path(task)).await.ok().json(),
        attached
    );
    assert_eq!(
        f.get("analyst", &content_path(task)).await.ok().body,
        REPORT
    );

    // Before the case is settled its sender reads no file.
    f.get("requester", &result_path(request))
        .await
        .refused(404, "request.not-found");
    f.settle("analyst", task, &attached["file"]).await.ok();

    let result = f
        .get(
            "requester",
            &format!("/v1/review-requests/{request}/result"),
        )
        .await
        .ok()
        .json();
    assert_eq!(result["result"]["report"], attached["file"]);
    assert_eq!(result["result"]["reportNumber"], "LAB-0042");
    let opened = f.get("requester", &result_path(request)).await.ok();
    assert_eq!(opened.body, REPORT);
    assert_eq!(opened.headers["content-type"], "application/pdf");
    assert_eq!(opened.headers["content-disposition"], "attachment");
    assert_eq!(opened.headers["cache-control"], "no-store");
    assert_eq!(opened.headers["x-content-type-options"], "nosniff");

    // Everybody else gets one answer, the one an unknown case gets.
    let unknown = f.get("other-requester", &result_path(Uuid::new_v4())).await;
    let forbidden = f.get("other-requester", &result_path(request)).await;
    let without_trace = |answer: &Answer| {
        let mut body = answer.json();
        body.as_object_mut().unwrap().remove("traceId");
        (answer.status, body)
    };
    assert_eq!(without_trace(&unknown), without_trace(&forbidden));
    for who in ["analyst", "colleague", "lead"] {
        let settled = f.get(who, &content_path(task)).await;
        let unknown = f.get(who, &content_path(Uuid::new_v4())).await;
        assert_eq!(settled.status, 404, "{who}");
        assert_eq!(without_trace(&settled), without_trace(&unknown), "{who}");
    }

    // Each release is in the audit once, without the document in clear.
    let releases = f.released();
    assert_eq!(releases.len(), 2, "{releases:?}");
    let audit = serde_json::to_string(&f.audit.entries()).unwrap();
    for canary in [
        attached["file"]["documentId"].as_str().unwrap(),
        attached["file"]["versionId"].as_str().unwrap(),
        attached["file"]["digest"].as_str().unwrap(),
        "LAB-0042",
    ] {
        assert!(!audit.contains(canary), "the audit holds {canary}");
    }
    for release in &releases {
        assert!(release["documentPseudonym"].is_string(), "{release}");
        assert!(release["documentVersionPseudonym"].is_string(), "{release}");
    }
    assert_eq!(f.files().await, (1, 0), "the named file is kept");
}

#[tokio::test]
async fn a_later_officer_opens_the_report_their_case_shows_while_they_hold_it() {
    let f = Fixture::new().await;
    let (_, tested) = f.held("lot-shown").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", tested, &report).await.ok();
    let (request, task) = f
        .certifying(
            "requester",
            "lot-shown",
            json!({"lot": "l", "report": report}),
        )
        .await;

    let opened = f.get("officer", &shown_path(task)).await.ok();
    assert_eq!(opened.body, REPORT);
    assert_eq!(opened.headers["content-type"], "application/pdf");
    assert_eq!(opened.headers["content-disposition"], "attachment");
    let released = f.released();
    assert_eq!(released.len(), 1, "{released:?}");
    assert_eq!(
        released[0]["reviewRequestPseudonym"],
        f.audit.reference("reviewRequestId", &request.to_string()),
        "the release names the later case: {}",
        released[0]
    );
    assert_eq!(
        released[0]["principalPseudonym"],
        f.audit.principal(&f.idp.issuer(), "officer")
    );

    // The file the case shows is not one it holds: no result can name it.
    f.get("officer", &file_path(task))
        .await
        .refused(404, "request.not-found");
    for who in ["second-officer", "lead", "analyst"] {
        f.get(who, &shown_path(task))
            .await
            .refused(404, "request.not-found");
    }
    f.get("requester", &shown_path(task))
        .await
        .refused(403, "profile.not-authorized");
    f.release("officer", task).await;
    f.get("officer", &shown_path(task))
        .await
        .refused(404, "request.not-found");
    f.claim("second-officer", task).await;
    assert_eq!(
        f.get("second-officer", &shown_path(task)).await.ok().body,
        REPORT
    );
}

/// An earlier release accepted choices that the declared date refuses.
#[tokio::test]
async fn an_open_case_with_a_choice_its_date_refuses_can_still_be_decided() {
    let f = Fixture::new().await;
    let choices = json!({"testedOn": {"enum": ["2026-10-20", "20/10/2026"]}});
    let earlier = async |reference: &str| {
        let (request, task) = f.held(reference).await;
        f.db.execute(
            "UPDATE casework_review_requests SET result_constraints=$2 WHERE request_id=$1",
            &[&request, &choices],
        )
        .await
        .unwrap();
        (request, task)
    };

    let (request, task) = earlier("lot-good-date").await;
    let report = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    let revision = f.revision(task).await;
    let mut other_form = decision(&report);
    other_form["decision"]["result"]["testedOn"] = json!("20/10/2026");
    let refused = f
        .send(
            "analyst",
            &format!("/v1/review-tasks/{task}/decisions"),
            Some(revision),
            other_form,
        )
        .await;
    refused.refused(400, "request.invalid");
    assert_eq!(refused.headers[VALIDATION_PATH_HEADER], "$.result/testedOn");
    assert_eq!(refused.headers[VALIDATION_REASON_HEADER], "schema-mismatch");
    let kept = f
        .get("analyst", &format!("/v1/review-tasks/{task}"))
        .await
        .ok()
        .json();
    assert_eq!(kept["state"]["held"]["holder"]["subject"], "analyst");
    assert_eq!(kept["heldByCaller"], true);
    assert_eq!(f.revision(task).await, revision);

    f.settle("analyst", task, &report).await.ok();
    let result = f
        .get(
            "requester",
            &format!("/v1/review-requests/{request}/result"),
        )
        .await
        .ok()
        .json();
    assert_eq!(result["outcome"], "tested");

    let (_, untested) = earlier("lot-not-tested").await;
    f.could_not_test(untested).await;

    let refused = f
        .send(
            "requester",
            "/v1/review-requests",
            None,
            json!({
                "policy": {"id": "seed-tests"},
                "subject": subject("lot-new"),
                "requesterReference": "lot-new",
                "context": {"mode": "submitted",
                            "snapshot": {"lot": "lot-0008", "samplingVisit": "visit-2"}},
                "resultConstraints": choices
            }),
        )
        .await;
    refused.refused(400, "request.invalid");
    assert_eq!(
        refused.headers[REVIEW_VALIDATION_PATH_HEADER],
        "$.resultConstraints/testedOn"
    );
}

#[tokio::test]
async fn a_list_of_work_names_no_file_and_never_asks_the_document_store() {
    let mut f = Fixture::new().await;
    let (_, tested) = f.held("lot-listed").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", tested, &report).await.ok();
    let (_, attached) = f.held("lot-attached").await;
    let held = f.attach("analyst", attached, REPORT).await.ok().json()["file"].clone();
    let (_, certifying) = f
        .certifying(
            "requester",
            "lot-listed",
            json!({"lot": "l", "report": report}),
        )
        .await;
    let (_, waiting) = f.case("lot-waiting").await;
    let asked = f.documents.with(|inner| inner.calls.len());

    for connected in [true, false] {
        if !connected {
            f.without_document_store();
        }
        for (who, path, listed) in [
            ("analyst", "/v1/review-tasks", attached),
            ("analyst", "/v1/review-tasks?sort=reference", attached),
            ("colleague", "/v1/review-tasks", waiting),
            ("colleague", "/v1/review-tasks/next", waiting),
            ("analyst", "/v1/review-tasks/holdings", attached),
            ("analyst", "/v1/review-tasks/own-decisions", tested),
            ("lead", "/v1/review-tasks/supervision", attached),
            ("officer", "/v1/review-tasks", certifying),
            ("officer", "/v1/review-tasks/holdings", certifying),
        ] {
            let page = f.get(who, path).await.ok();
            let text = String::from_utf8(page.body.clone()).unwrap();
            assert!(text.contains(&listed.to_string()), "{who} {path}: {text}");
            for file in [&report, &held] {
                for member in ["documentId", "versionId", "digest"] {
                    let value = file[member].as_str().unwrap();
                    assert!(!text.contains(value), "{who} {path} names {member}: {text}");
                }
            }
        }
    }
    assert_eq!(f.documents.with(|inner| inner.calls.len()), asked);
}

#[tokio::test]
async fn a_shown_file_opens_only_where_its_sender_declared_it_and_may_open_it() {
    let f = Fixture::new().await;
    let (_, tested) = f.held("lot-declared").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();

    // Not yet a result: its sender cannot open it either.
    let (_, early) = f
        .certifying("requester", "early", json!({"lot": "l", "report": report}))
        .await;
    f.get("officer", &shown_path(early))
        .await
        .refused(404, "request.not-found");
    f.settle("analyst", tested, &report).await.ok();
    f.get("officer", &shown_path(early)).await.ok();

    let mut altered = report.clone();
    altered["digest"] = json!(digest(OTHER_REPORT));
    let mut unknown = report.clone();
    unknown["documentId"] = json!(Uuid::new_v4());
    for (sender, reference, snapshot) in [
        (
            "other-requester",
            "another-sender",
            json!({"lot": "l", "report": report}),
        ),
        (
            "requester",
            "in-text",
            json!({"lot": "l", "remarks": report.to_string()}),
        ),
        (
            "requester",
            "in-an-unmarked-property",
            json!({"lot": "l", "unmarked": report}),
        ),
        (
            "requester",
            "altered",
            json!({"lot": "l", "report": altered}),
        ),
        (
            "requester",
            "unknown",
            json!({"lot": "l", "report": unknown}),
        ),
    ] {
        let (_, task) = f.certifying(sender, reference, snapshot).await;
        let answer = f.get("officer", &shown_path(task)).await;
        assert_eq!(answer.status, 404, "{reference}");
        answer.refused(404, "request.not-found");
    }
    let malformed = f
        .send(
            "requester",
            "/v1/review-requests",
            None,
            json!({
                "policy": {"id": "certify-seed-lots"}, "subject": subject("malformed"),
                "requesterReference": "malformed",
                "context": {"mode": "submitted",
                            "snapshot": {"lot": "l", "report": "report.pdf"}}
            }),
        )
        .await;
    assert_eq!(malformed.status, 400, "a shown file has the exact shape");
    assert_eq!(f.released().len(), 1);
}

/// A stored reference that does not read is reported and not taken for a
/// missing file.
#[tokio::test]
async fn a_stored_reference_that_does_not_read_is_an_error() {
    let f = Fixture::new().await;
    let (request, tested) = f.held("lot-damaged").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", tested, &report).await.ok();
    let (certifying, shown) = f
        .certifying(
            "requester",
            "of-damaged",
            json!({"lot": "l", "report": report}),
        )
        .await;
    for (table, column, path, id) in [
        (
            "casework_review_requests",
            "context",
            "{report}",
            certifying,
        ),
        ("casework_review_results", "result", "{report}", request),
    ] {
        let changed =
            f.db.execute(
                &format!(
                    "UPDATE {table} SET {column}=jsonb_set({column},'{path}','\"damaged\"',false)
                      WHERE request_id=$1 AND {column} #> '{path}' IS NOT NULL"
                ),
                &[&id],
            )
            .await
            .unwrap();
        assert_eq!(changed, 1, "{table}");
    }
    let content = format!("/v1/review-requests/{request}/result/file");
    for (who, path) in [("officer", shown_path(shown)), ("requester", content)] {
        assert_eq!(f.get(who, &path).await.status, 500, "{path}");
    }
}

#[tokio::test]
async fn a_shown_file_closes_when_its_sender_loses_it() {
    let mut f = Fixture::new().await;
    // A cancelled first case never had a result.
    let (cancelled, tested) = f.held("lot-cancelled-first").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();
    let (_, task) = f
        .certifying(
            "requester",
            "of-cancelled",
            json!({"lot": "l", "report": report}),
        )
        .await;
    f.send(
        "requester",
        &format!("/v1/review-requests/{cancelled}/cancel"),
        None,
        json!({"subject": subject("lot-cancelled-first"), "reason": "Sent twice"}),
    )
    .await
    .ok();
    f.get("officer", &shown_path(task))
        .await
        .refused(404, "request.not-found");

    let (first, tested) = f.held("lot-expiring").await;
    let report = f.attach("analyst", tested, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", tested, &report).await.ok();
    let (_, task) = f
        .certifying(
            "requester",
            "of-expiring",
            json!({"lot": "l", "report": report}),
        )
        .await;
    f.get("officer", &shown_path(task)).await.ok();

    // The sender is no longer trusted, so it could not open the file itself.
    let trusted = f.project.clone();
    f.project
        .trusted_producers
        .retain(|producer| producer.id != "requester");
    f.restart().await;
    f.get("officer", &shown_path(task))
        .await
        .refused(404, "request.not-found");
    f.project = trusted;
    f.restart().await;
    f.get("officer", &shown_path(task)).await.ok();

    f.expire(first).await;
    f.get("officer", &shown_path(task))
        .await
        .refused(404, "request.not-found");
    f.service.erase_expired_reviews().await.unwrap();
    f.get("officer", &shown_path(task))
        .await
        .refused(404, "request.not-found");
}

#[tokio::test]
async fn only_the_current_holder_reads_changes_or_settles_with_the_file() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-holder").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    // A colleague sees the task and not its file. A supervisor who may not
    // decide sees neither.
    for (who, status, code) in [
        ("colleague", 409, "review.task-not-held"),
        ("lead", 404, "request.not-found"),
    ] {
        f.get(who, &file_path(task))
            .await
            .refused(404, "request.not-found");
        f.get(who, &content_path(task))
            .await
            .refused(404, "request.not-found");
        f.attach(who, task, OTHER_REPORT)
            .await
            .refused(status, code);
        f.call(who, "DELETE", &file_path(task), &[], Body::empty())
            .await
            .refused(status, code);
    }
    f.get("requester", &content_path(task))
        .await
        .refused(403, "profile.not-authorized");

    // The file stays with the case: the next holder opens it before settling,
    // and the person who let go reads nothing more.
    f.release("analyst", task).await;
    f.get("analyst", &content_path(task))
        .await
        .refused(404, "request.not-found");
    f.claim("colleague", task).await;
    assert_eq!(
        f.get("colleague", &content_path(task)).await.ok().body,
        REPORT
    );
    f.settle("colleague", task, &file).await.ok();
    let actors: Vec<(String, String)> =
        f.db.query(
            "SELECT kind,actor_ref FROM casework_review_history
              WHERE task_id=$1 AND kind IN('task-file-attached','review-decided')
              ORDER BY occurred_at",
            &[&task],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(actors.len(), 2, "{actors:?}");
    assert_ne!(
        actors[0].1, actors[1].1,
        "the history tells who attached the file from who settled"
    );
}

#[tokio::test]
async fn a_result_names_only_the_ready_file_on_its_own_task() {
    let f = Fixture::new().await;
    let (_, other_task) = f.held("lot-other").await;
    let elsewhere = f
        .attach("analyst", other_task, OTHER_REPORT)
        .await
        .ok()
        .json()["file"]
        .clone();
    let (_, task) = f.held("lot-own").await;

    // Nothing attached, and a file of another case.
    f.settle("analyst", task, &elsewhere)
        .await
        .refused(409, "review.file-not-attached");
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &elsewhere)
        .await
        .refused(409, "review.file-not-attached");
    // Each value of the reference is compared, not only the document.
    for (member, value) in [
        ("versionId", json!(Uuid::new_v4())),
        ("digest", json!(digest(OTHER_REPORT))),
        ("byteSize", json!(REPORT.len() + 1)),
    ] {
        let mut changed = file.clone();
        changed[member] = value;
        f.settle("analyst", task, &changed)
            .await
            .refused(409, "review.file-not-attached");
    }
    // A checked file only.
    for status in [
        "awaiting-content",
        "pending",
        "rejected",
        "suspended",
        "erased",
    ] {
        f.documents.set_status(document_id(&file), status);
        f.settle("analyst", task, &file)
            .await
            .refused(409, "review.file-not-ready");
    }
    f.documents.set_status(document_id(&file), "ready");

    // A replaced file cannot be named, and its removal is listed at once.
    let replacement = f.attach("analyst", task, OTHER_REPORT).await.ok().json()["file"].clone();
    assert_eq!(f.files().await, (2, 1));
    f.settle("analyst", task, &file)
        .await
        .refused(409, "review.file-not-attached");
    f.settle("analyst", task, &replacement).await.ok();
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.documents.status(document_id(&file)), "erased");
    assert_eq!(f.documents.status(document_id(&replacement)), "ready");
}

#[tokio::test]
async fn a_file_the_policy_or_the_store_does_not_accept_changes_nothing() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-refused").await;
    f.attach_as("analyst", task, REPORT, "text/html", &digest(REPORT))
        .await
        .refused(422, "review.file-not-accepted");
    for headers in [
        vec![("content-type", "application/pdf".to_owned())],
        vec![
            ("content-type", "application/pdf".to_owned()),
            ("content-length", "0".to_owned()),
            ("registry-content-digest", digest(b"")),
        ],
        vec![
            ("content-type", "application/pdf".to_owned()),
            ("content-length", REPORT.len().to_string()),
            ("registry-content-digest", "not-a-digest".to_owned()),
        ],
    ] {
        f.call("analyst", "PUT", &file_path(task), &headers, Body::empty())
            .await
            .refused(400, "request.invalid");
    }
    // Eleven mebibytes are over this policy's limit but under the route's.
    let large = vec![0_u8; 11 * 1024 * 1024];
    f.attach("analyst", task, &large)
        .await
        .refused(422, "review.file-not-accepted");
    assert_eq!(f.files().await, (0, 0));
    f.documents.with(|inner| {
        assert!(inner.calls.is_empty(), "{:?}", inner.calls);
    });

    // Bytes that differ from their digest are never kept, and the person can
    // send the right ones to the same place.
    f.attach_as(
        "analyst",
        task,
        OTHER_REPORT,
        "application/pdf",
        &digest(REPORT),
    )
    .await
    .refused(422, "review.file-not-accepted");
    // The route still limits every other body to one mebibyte.
    let draft = format!("/v1/review-tasks/{task}/draft");
    f.call(
        "analyst",
        "PUT",
        &draft,
        &[("content-type", "application/json".to_owned())],
        Body::from(vec![b' '; 2 * 1024 * 1024]),
    )
    .await
    .refused(413, "request.body-too-large");
}

/// Move the clock without waiting, and let what fell due run. Poll it to its
/// end: dropped halfway, it leaves the clock stopped.
async fn pass(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
    tokio::task::yield_now().await;
}

/// Twelve openings of a file of ten MiB, each after its first bytes. They
/// leave no room for a thirteenth.
async fn twelve_readers(f: &Fixture, path: &str) -> Vec<axum::body::BodyDataStream> {
    let mut readers = Vec::new();
    for _ in 0..12 {
        let response = f
            .respond("requester", "GET", path, &[], Body::empty())
            .await;
        assert_eq!(response.status(), 200);
        let mut body = response.into_body().into_data_stream();
        assert!(!body.next().await.unwrap().unwrap().is_empty());
        readers.push(body);
    }
    f.get("requester", path)
        .await
        .refused(503, "review.file-store-unavailable");
    readers
}

#[tokio::test]
async fn readers_who_stop_reading_leave_room_for_another_reader() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-stalled").await;
    let mut report = b"%PDF-1.7 synthetic long report".to_vec();
    report.resize(10 * 1024 * 1024, 7);
    let file = f.attach("analyst", task, &report).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();
    let path = result_path(request);

    // A reader who closes the connection makes room before any deadline.
    drop(twelve_readers(&f, &path).await);
    assert_eq!(f.get("requester", &path).await.ok().body, report);

    // One who keeps it open makes room at the deadline: a file of ten MiB has
    // 140 seconds to leave.
    let stalled = twelve_readers(&f, &path).await;
    pass(141).await;
    assert_eq!(f.get("requester", &path).await.ok().body, report);
    for mut body in stalled {
        // The answer is cut off, never completed short.
        let mut end = body.next().await;
        while let Some(Ok(_)) = end {
            end = body.next().await;
        }
        assert!(end.expect("the answer does not end as complete").is_err());
    }
}

#[tokio::test]
async fn a_store_that_never_answers_holds_an_opening_for_the_length_of_its_file() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-silent").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();
    f.documents.with(|inner| inner.controls.silent = true);
    let path = result_path(request);
    let opening = f.get("requester", &path);
    let time_passes = async {
        while f
            .documents
            .with(|inner| inner.calls.last() != Some(&"unanswered"))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // A file below one MiB has 68 seconds to arrive.
        pass(69).await;
    };
    let (answer, ()) = tokio::time::timeout(Duration::from_secs(80), async {
        tokio::join!(opening, time_passes)
    })
    .await
    .expect("the opening ends at the deadline of its file");
    answer.refused(503, "review.file-store-unavailable");
    f.documents.with(|inner| inner.controls.silent = false);
    assert_eq!(f.get("requester", &path).await.ok().body, REPORT);
}

#[tokio::test]
async fn a_lost_reply_or_an_outage_leaves_a_case_the_person_continues() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-outage").await;

    // The store is down before anything is reserved.
    f.documents.with(|inner| inner.controls.down = true);
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    assert_eq!(f.files().await, (0, 0));

    // The bytes arrive and the reply is lost. Sending the file again finds the
    // same document and sends nothing twice.
    f.documents.with(|inner| {
        inner.controls.down = false;
        inner.controls.lose_upload_reply = true;
    });
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    f.documents
        .with(|inner| inner.controls.lose_upload_reply = false);
    let found = f.get("analyst", &file_path(task)).await.ok().json();
    assert_eq!(found["status"], "ready");
    let again = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(again, found);
    f.documents.with(|inner| {
        assert_eq!(inner.documents.len(), 1);
        let uploads = inner.calls.iter().filter(|call| **call == "upload").count();
        assert_eq!(uploads, 1);
    });

    // An outage while settling changes nothing; the case settles afterwards.
    f.documents.with(|inner| inner.controls.down = true);
    f.settle("analyst", task, &found["file"])
        .await
        .refused(503, "review.file-store-unavailable");
    f.documents.with(|inner| inner.controls.down = false);
    let revision = f.revision(task).await;
    let path = format!("/v1/review-tasks/{task}/decisions");
    let headers = [
        ("content-type", "application/json".to_owned()),
        ("idempotency-key", "settle-lot-outage".to_owned()),
        ("if-match", format!("\"{revision}\"")),
    ];
    let body = decision(&found["file"]).to_string();
    let settled = f
        .call("analyst", "POST", &path, &headers, Body::from(body.clone()))
        .await
        .ok();
    assert_eq!(settled.status, 204);
    // A repeat of a decision whose reply was lost is answered while the store
    // is down.
    f.documents.with(|inner| inner.controls.down = true);
    let repeated = f
        .call("analyst", "POST", &path, &headers, Body::from(body))
        .await;
    assert_eq!(repeated.status, 204);
    f.get("requester", &result_path(request))
        .await
        .refused(503, "review.file-store-unavailable");
    f.documents.with(|inner| inner.controls.down = false);
    f.get("requester", &result_path(request)).await.ok();
}

#[tokio::test]
async fn a_reservation_whose_reply_was_lost_is_found_again() {
    let mut f = Fixture::new().await;
    let (_, task) = f.held("lot-reserved").await;
    f.documents
        .with(|inner| inner.controls.lose_reservation_reply = true);
    for _ in 0..2 {
        f.attach("analyst", task, REPORT)
            .await
            .refused(503, "review.file-store-unavailable");
    }
    assert_eq!(f.files().await, (0, 0));

    // Casework starts again before the person sends the file once more.
    f.restart().await;
    f.documents
        .with(|inner| inner.controls.lose_reservation_reply = false);
    let attached = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(attached["status"], "ready");
    assert_eq!(f.files().await, (1, 0));
    f.documents.with(|inner| {
        let documents: Vec<_> = inner.documents.keys().copied().collect();
        assert_eq!(documents, [document_id(&attached["file"])]);
    });
}

/// A person whose reservation can lead nowhere starts again with a fresh one
/// instead of meeting the same refusal for good.
#[tokio::test]
async fn a_lost_reservation_that_leads_nowhere_is_not_used_again() {
    type Change = fn(&mut document_store::Inner, Uuid);
    let f = Fixture::new().await;
    let cases: [(&str, Change); 4] = [
        ("lapsed", |inner, _| {
            inner.controls.reservations_lapsed = true;
        }),
        ("expired-key", |inner, _| inner.controls.keys_expired = true),
        ("removed", |inner, lost| {
            inner.documents.get_mut(&lost).unwrap().status = "erased";
        }),
        // The operator corrected the document policy or the custodian.
        ("corrected-connection", |inner, lost| {
            inner.documents.get_mut(&lost).unwrap().reservation["policyId"] = json!("former");
        }),
    ];
    for (case, change) in cases {
        let (_, task) = f.held(&format!("lot-{case}")).await;
        f.documents.with(|inner| {
            inner.documents.clear();
            inner.controls = document_store::Controls {
                lose_reservation_reply: true,
                ..Default::default()
            };
        });
        f.attach("analyst", task, REPORT)
            .await
            .refused(503, "review.file-store-unavailable");
        let lost = f.documents.with(|inner| {
            inner.controls.lose_reservation_reply = false;
            let lost = *inner.documents.keys().next().unwrap();
            change(inner, lost);
            lost
        });
        let logs = CapturedDiagnosticLogs::default();
        let subscriber = logs.subscriber();
        let attached = f
            .attach("analyst", task, REPORT)
            .with_subscriber(subscriber)
            .await
            .ok()
            .json();
        assert_eq!(attached["status"], "ready", "{case}");
        assert_ne!(document_id(&attached["file"]), lost, "{case}");

        // The operator sees that it happened, and nothing about the upload.
        let text = logs.text();
        assert_eq!(
            text.matches("can no longer be used").count(),
            1,
            "{case}: {text}"
        );
        let key = f.documents.with(|inner| inner.documents[&lost].key.clone());
        for private in [
            key,
            lost.to_string(),
            task.to_string(),
            digest(REPORT),
            "analyst".to_owned(),
        ] {
            assert!(!text.contains(&private), "{case}: {text}");
        }

        // The fresh key is a random one, like every key made before keys were
        // derived. The file it brought continues under it.
        f.documents
            .with(|inner| inner.controls = document_store::Controls::default());
        let again = f.attach("analyst", task, REPORT).await.ok().json();
        assert_eq!(again, attached, "{case}");
    }
}

/// A correction of the document policy reaches a file that is already on a
/// case: sending it again places it under the corrected policy.
#[tokio::test]
async fn a_file_on_a_case_moves_to_the_corrected_document_policy() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-corrected").await;
    let before = f.attach("analyst", task, REPORT).await.ok().json();
    f.documents.with(|inner| {
        let document = inner.documents.get_mut(&document_id(&before["file"]));
        document.unwrap().reservation["policyId"] = json!("former");
    });
    let after = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(after["status"], "ready");
    assert_ne!(after["file"]["documentId"], before["file"]["documentId"]);
    assert_eq!(f.files().await, (1, 1), "the earlier one waits for removal");
}

#[tokio::test]
async fn a_lost_reservation_serves_no_other_file_task_or_person() {
    let f = Fixture::new().await;
    let lose = |lose| {
        f.documents
            .with(|inner| inner.controls.lose_reservation_reply = lose);
    };
    let (_, task) = f.held("lot-first").await;
    let (_, other_task) = f.held("lot-second").await;
    lose(true);
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    lose(false);
    let lost = f
        .documents
        .with(|inner| *inner.documents.keys().next().unwrap());

    // The same person and bytes on another task.
    let elsewhere = f.attach("analyst", other_task, REPORT).await.ok().json();
    // Another person and the same bytes on the same task.
    f.release("analyst", task).await;
    f.claim("colleague", task).await;
    let colleague = f.attach("colleague", task, REPORT).await.ok().json();
    // Another file on the same task.
    let other_file = f.attach("colleague", task, OTHER_REPORT).await.ok().json();
    assert_eq!(other_file["file"]["digest"], digest(OTHER_REPORT));

    let named = [&elsewhere, &colleague, &other_file].map(|answer| document_id(&answer["file"]));
    let distinct: std::collections::BTreeSet<_> = named.into_iter().chain([lost]).collect();
    assert_eq!(distinct.len(), 4, "{named:?} and {lost}");
    f.documents.with(|inner| {
        assert_eq!(inner.documents[&lost].content, None);
        assert_eq!(inner.documents.len(), 4);
    });
}

#[tokio::test]
async fn two_uploads_of_one_file_at_once_name_one_document() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-twice").await;
    let pause = Arc::new(document_store::Pause::default());
    f.documents
        .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));
    let (slow, fast) = tokio::join!(f.attach("analyst", task, REPORT), async {
        pause.reached.notified().await;
        let fast = f.attach("analyst", task, REPORT).await;
        pause.go.notify_one();
        fast
    });
    let fast = fast.ok().json();
    assert_eq!(slow.ok().json(), fast);
    assert_eq!(f.files().await, (1, 0), "one file, and no removal of it");
    let attached = f.audit.responses("review-file-attached");
    let changed = attached
        .iter()
        .filter(|record| record["eventId"].is_string());
    assert_eq!((attached.len(), changed.count()), (2, 1), "{attached:?}");
    assert!(
        attached
            .iter()
            .any(|record| record["outcome"] == "unchanged"),
        "{attached:?}"
    );
    f.documents.with(|inner| {
        let documents: Vec<_> = inner.documents.keys().copied().collect();
        assert_eq!(documents, [document_id(&fast["file"])]);
    });
}

/// Of two different files sent at once the case takes one. The other gives its
/// place in the store back, and the file the case took stays.
#[tokio::test]
async fn an_upload_the_case_did_not_take_gives_its_place_back() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-parallel").await;
    let (_, waiting) = f.held("lot-waiting").await;
    let room = (REPORT.len() + OTHER_REPORT.len()) as u64;
    let pause = Arc::new(document_store::Pause::default());
    f.documents.with(|inner| {
        inner.controls.quota = Some(room);
        inner.controls.pause_reservation = Some(Arc::clone(&pause));
    });
    let (slow, taken) = tokio::join!(f.attach("analyst", task, REPORT), async {
        pause.reached.notified().await;
        let taken = f.attach("analyst", task, OTHER_REPORT).await.ok().json();
        pause.go.notify_one();
        document_id(&taken["file"])
    });
    slow.refused(409, "review.file-not-attached");
    assert_eq!(f.files().await, (1, 1));

    // Until the removal is accepted the store has no room, and the log tells
    // the operator so. The person gets the answer of any other outage.
    let logs = CapturedDiagnosticLogs::default();
    let subscriber = logs.subscriber();
    f.attach("analyst", waiting, REPORT)
        .with_subscriber(subscriber)
        .await
        .refused(503, "review.file-store-unavailable");
    let logged = logs.text();
    assert!(logged.contains("custody.quota-exceeded"), "{logged}");
    assert!(logged.contains("maximumCustodianBytes"), "{logged}");

    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.documents.status(taken), "ready");
    assert_eq!(
        f.get("analyst", &content_path(task)).await.ok().body,
        OTHER_REPORT
    );
    f.attach("analyst", waiting, REPORT).await.ok();
}

/// A case that ends, stops or changes hands between the reservation and the
/// moment the case would name the file takes nothing and leaves nothing.
#[tokio::test]
async fn a_case_that_moved_on_during_an_upload_leaves_no_reservation_behind() {
    let f = Fixture::new().await;
    for (change, code) in [
        ("released", "review.task-not-held"),
        ("blocked", "review.blocked"),
        ("settled", "review.task-not-held"),
    ] {
        let (request, task) = f.held(&format!("lot-moved-on-{change}")).await;
        let pause = Arc::new(document_store::Pause::default());
        f.documents.with(|inner| {
            inner.documents.clear();
            inner.controls.pause_reservation = Some(Arc::clone(&pause));
        });
        let (refused, ()) = tokio::join!(f.attach("analyst", task, REPORT), async {
            pause.reached.notified().await;
            match change {
                "released" => f.release("analyst", task).await,
                "blocked" => f.store_unknown_control(request).await,
                _ => f.could_not_test(task).await,
            }
            pause.go.notify_one();
        });
        refused.refused(409, code);
        assert_eq!(f.files().await, (0, 1), "{change}");
        let reserved = f
            .documents
            .with(|inner| *inner.documents.keys().next().unwrap());

        // The same person may send the file again before the removal is done.
        // The key leads to the document that waits, so another one is made.
        if change == "released" {
            f.claim("analyst", task).await;
            let again = f.attach("analyst", task, REPORT).await.ok().json();
            assert_ne!(document_id(&again["file"]), reserved);
            assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
            assert_eq!(f.documents.status(document_id(&again["file"])), "ready");
            f.call("analyst", "DELETE", &file_path(task), &[], Body::empty())
                .await
                .ok();
        }
        assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
        assert_eq!(f.documents.status(reserved), "erased", "{change}");
        assert_eq!(f.files().await, (0, 0), "{change}");
    }
}

/// Two uploads of one file share one document. When the case took it from the
/// first, the second one does not give it up, even after the case was let go.
#[tokio::test]
async fn a_late_upload_does_not_give_up_the_file_its_twin_attached() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-late-twin").await;
    let pause = Arc::new(document_store::Pause::default());
    f.documents
        .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));
    let (late, attached) = tokio::join!(f.attach("analyst", task, REPORT), async {
        pause.reached.notified().await;
        let attached = f.attach("analyst", task, REPORT).await.ok().json();
        f.release("analyst", task).await;
        pause.go.notify_one();
        document_id(&attached["file"])
    });
    late.refused(409, "review.task-not-held");
    assert_eq!(f.files().await, (1, 0), "nothing waits for removal");
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 0);
    f.claim("colleague", task).await;
    assert_eq!(f.documents.status(attached), "ready");
    assert_eq!(
        f.get("colleague", &content_path(task)).await.ok().body,
        REPORT
    );
}

/// The other order: the first upload gave the shared document up, so the
/// second one attaches the file with a document of its own.
#[tokio::test]
async fn a_late_upload_names_no_document_its_twin_gave_up() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-given-up").await;
    let [first, second] = [(); 2].map(|()| Arc::new(document_store::Pause::default()));
    let hold = |pause: &Arc<document_store::Pause>| {
        f.documents
            .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(pause)));
    };
    hold(&first);
    let given_up = async {
        let answer = f.attach("analyst", task, REPORT).await;
        answer.refused(409, "review.task-not-held");
        assert_eq!(f.files().await, (0, 1));
        f.claim("analyst", task).await;
        second.go.notify_one();
    };
    let late = async {
        first.reached.notified().await;
        hold(&second);
        f.attach("analyst", task, REPORT).await
    };
    let release = async {
        second.reached.notified().await;
        f.release("analyst", task).await;
        first.go.notify_one();
    };
    let ((), late, ()) = tokio::join!(given_up, late, release);
    let attached = document_id(&late.ok().json()["file"]);
    assert_eq!(f.files().await, (1, 1));
    f.documents
        .with(|inner| assert_eq!(inner.documents.len(), 2));
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.documents.status(attached), "ready");
    assert_eq!(
        f.get("analyst", &content_path(task)).await.ok().body,
        REPORT
    );
}

/// The second reservation, made when the key leads nowhere, is given up like
/// the first.
#[tokio::test]
async fn a_second_reservation_the_case_did_not_take_is_given_up() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-second-reservation").await;
    f.documents
        .with(|inner| inner.controls.lose_reservation_reply = true);
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    let pause = Arc::new(document_store::Pause::default());
    let lost = f.documents.with(|inner| {
        inner.controls.lose_reservation_reply = false;
        inner.controls.pause_reservation = Some(Arc::clone(&pause));
        let (id, document) = inner.documents.iter_mut().next().unwrap();
        document.status = "erased";
        *id
    });
    let (refused, ()) = tokio::join!(f.attach("analyst", task, REPORT), async {
        // The first answer leads to the lost document, the second is held.
        pause.reached.notified().await;
        let second = Arc::new(document_store::Pause::default());
        f.documents
            .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&second)));
        pause.go.notify_one();
        second.reached.notified().await;
        f.release("analyst", task).await;
        second.go.notify_one();
    });
    refused.refused(409, "review.task-not-held");
    assert_eq!(f.files().await, (0, 1));
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    f.documents.with(|inner| {
        assert_eq!(inner.documents.len(), 2);
        assert!(inner.documents.contains_key(&lost));
        assert!(inner
            .documents
            .values()
            .all(|document| document.status == "erased"));
    });
}

/// A sender who leaves between the reservation and its naming stops neither:
/// the document is on the case, or waits for its removal.
#[tokio::test]
async fn a_sender_who_leaves_leaves_no_reservation_behind() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-sender-left").await;
    f.leave_during_reservation(task).await.go.notify_one();
    f.files_become((1, 0)).await;
    let requests: Vec<Value> = f
        .audit
        .entries()
        .into_iter()
        .filter(|entry| {
            entry["phase"] == "request"
                && entry["record"]["event"] == "casework.review-file-attached"
        })
        .collect();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]["record"]["traceId"].is_string(),
        "the record still names its request: {requests:?}"
    );
    let attached = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(attached["status"], "ready");
    f.documents
        .with(|inner| assert_eq!(inner.documents.len(), 1));

    let (_, task) = f.held("lot-sender-left-and-released").await;
    let pause = f.leave_during_reservation(task).await;
    f.release("analyst", task).await;
    pause.go.notify_one();
    f.files_become((1, 1)).await;
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.documents.status(document_id(&attached["file"])), "ready");
}

/// A stop waits for a reservation whose sender left.
#[tokio::test]
async fn a_stop_lets_a_reservation_end() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-stopping").await;
    let pause = f.leave_during_reservation(task).await;
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let work = tokio::spawn(registry_casework::background_work_for_test(
        f.service.clone(),
        stopping,
        Duration::from_secs(3600),
    ));
    stop.send_replace(true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!work.is_finished(), "the reservation is still under way");
    pause.go.notify_one();
    work.await.unwrap();
    assert_eq!(f.files().await, (1, 0));
}

/// A runtime file over the database, issuer and document store of a
/// [`Fixture`], in production posture, with its package applied.
struct Deployment {
    runtime: std::path::PathBuf,
    url: String,
    /// The token of the analyst who holds the case.
    analyst: String,
    root: tempfile::TempDir,
    /// Its listener's port, reserved for every start of the deployment.
    listener: ReservedPort,
}

/// The `casework` program of a [`Deployment`]. It is killed when dropped.
struct Program {
    child: std::process::Child,
    url: String,
    analyst: String,
    logs: std::path::PathBuf,
    _root: tempfile::TempDir,
    _listener: ReservedPort,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Deployment {
    /// Apply a package of the fixture's project, with `change` made to its
    /// runtime file.
    async fn apply(f: &Fixture, change: impl FnOnce(&mut Value)) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let package = root.path().join("package");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(
            package.join("casework.yaml"),
            serde_json::to_vec_pretty(&f.project).unwrap(),
        )
        .unwrap();
        registry_platform_config::write_sum_file(
            &package,
            None,
            &registry_casework::package_limits(),
            registry_casework::PACKAGE_COMMAND,
        )
        .unwrap();
        // The program does not accept the algorithm `MockIdp` signs with.
        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let jwks = jwks_from_private_jwk(&key).to_string();
        let secrets = root.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, bytes) in [
            ("database", f.database_url.as_bytes()),
            ("issuer-jwks", jwks.as_bytes()),
            ("audit", &[7; 32]),
            ("store-client", b"casework-client"),
            ("completion-key", &[9; 32]),
            (
                "store-key",
                registry_platform_testing::fixtures::ED25519_PRIVATE_JWK.as_bytes(),
            ),
        ] {
            let path = secrets.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let listener = ReservedPort::new();
        let bind = listener.address();
        let store = f.documents.serve().await;
        let mut document = json!({
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
            "kind": "CaseworkRuntimeConfig",
            "identity": {"databaseId": "review-files-program"},
            "package": {"root": package},
            "listener": {"bind": bind.to_string(), "tlsTermination": "loopback-plaintext"},
            "secretProviders": {"file": {"root": secrets}},
            "database": {
                "runtimeUrlRef": "secret:file/database",
                "migrationUrlRef": "secret:file/database",
                "transport": "loopback-plaintext"
            },
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": f.idp.issuer(), "audience": AUDIENCE, "allowedClients": [CLIENT],
                "jwksSource": {"type": "static", "documentRef": "secret:file/issuer-jwks"}
            }}}},
            "audit": {"path": root.path().join("audit.ndjson"),
                      "hashKeyRef": "secret:file/audit", "retentionDays": 90},
            "documentStore": {
                "baseUrl": store, "policyId": "case-files",
                "custodianSubject": document_store::SERVICE_SUBJECT,
                "tokenEndpoint": format!("{store}oauth2/token"),
                "clientAssertionAudience": store,
                "clientIdRef": "secret:file/store-client",
                "clientAssertionKeyRef": "secret:file/store-key"
            }
        });
        change(&mut document);
        let runtime = root.path().join("runtime.yaml");
        std::fs::write(&runtime, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        let config = registry_casework::RuntimeConfig::load(
            &runtime,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .unwrap()
        .config;
        let user = f.store.current_user().await.unwrap();
        f.store
            .apply_activation(
                &user,
                &ActivationCandidate {
                    posture: Posture::Production,
                    database_id: "review-files-program",
                    package_digest: &config.package_digest().unwrap(),
                    project: &f.project,
                    providers: &[],
                    completion_destinations: &config.completion_destination_ids(),
                    document_store: true,
                },
                &ApplyRequest::default(),
            )
            .await
            .unwrap();
        Self {
            runtime,
            url: format!("http://{bind}"),
            analyst: sign_compact_jwt_with_key(
                &key,
                "at+jwt",
                key.kid.as_deref().unwrap(),
                json!({"iss": f.idp.issuer(), "aud": AUDIENCE, "sub": "analyst", "azp": CLIENT,
                       "scope": "casework:staff", "registry_actor_kind": "human",
                       "exp": chrono::Utc::now().timestamp() + 300}),
            ),
            root,
            listener,
        }
    }
}

impl Program {
    /// Start it on a [`Deployment`] of the fixture.
    async fn start(f: &Fixture, change: impl FnOnce(&mut Value)) -> Self {
        let Deployment {
            runtime,
            url,
            analyst,
            root,
            listener,
        } = Deployment::apply(f, change).await;
        let logs = root.path().join("log");
        let output = std::fs::File::create(&logs).unwrap();
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_casework"))
            .args(["--posture", "production", "--runtime-config"])
            .arg(&runtime)
            .arg("serve")
            .env_remove("REGISTRY_STACK_POSTURE")
            .env_remove("CASEWORK_LOG")
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        Self {
            child,
            url,
            analyst,
            logs,
            _root: root,
            _listener: listener,
        }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.logs).unwrap()
    }

    async fn ready(&mut self) {
        let client = registry_platform_httputil::reqwest_client();
        for _ in 0..1500 {
            if let Ok(answer) = client.get(format!("{}/ready", self.url)).send().await {
                if answer.status().is_success() {
                    return;
                }
            }
            assert!(self.running(), "Casework ended: {}", self.text());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("Casework is not ready: {}", self.text());
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn terminate(&self) {
        let sent = std::process::Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    async fn exit_code(&mut self) -> Option<i32> {
        for _ in 0..1000 {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("Casework did not end: {}", self.text());
    }

    fn attach(&self, task: Uuid) -> reqwest::RequestBuilder {
        registry_platform_httputil::reqwest_client()
            .put(format!("{}{}", self.url, file_path(task)))
            .bearer_auth(&self.analyst)
            .header("content-type", "application/pdf")
            .header("registry-content-digest", digest(REPORT))
            .body(REPORT)
    }
}

/// The program that is told to end waits for a reservation whose sender left,
/// so the case names the document the store holds for it.
#[tokio::test]
async fn a_terminated_casework_ends_its_file_reservation_and_exits_cleanly() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-terminated").await;
    let mut casework = Program::start(&f, |_| {}).await;
    casework.ready().await;
    let pause = Arc::new(document_store::Pause::default());
    f.documents
        .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));
    tokio::select! {
        answer = casework.attach(task).send() => {
            panic!("the answer is held back: {answer:?} {}", casework.text())
        }
        () = pause.reached.notified() => {}
    }

    casework.terminate();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(casework.running(), "the reservation is still under way");
    assert_eq!(f.files().await, (0, 0));
    pause.go.notify_one();
    assert_eq!(casework.exit_code().await, Some(0), "{}", casework.text());
    assert_eq!(f.files().await, (1, 0));
}

/// Without the `documentStore` block the program says so and serves every case
/// that needs no file.
#[tokio::test]
async fn casework_starts_without_the_document_store_and_says_so() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-no-store").await;
    let mut casework = Program::start(&f, |runtime| {
        runtime.as_object_mut().unwrap().remove("documentStore");
    })
    .await;
    casework.ready().await;
    let logged = casework.text();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("\"ERROR\"")
                && line.contains("until documentStore is configured")),
        "{logged}"
    );

    let refused = casework.attach(task).send().await.unwrap();
    assert_eq!(refused.status(), 503);
    let problem: Value = refused.json().await.unwrap();
    assert_eq!(problem["code"], "review.file-store-not-configured");
    let settled = registry_platform_httputil::reqwest_client()
        .post(format!("{}/v1/review-tasks/{task}/decisions", casework.url))
        .bearer_auth(&casework.analyst)
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header("if-match", format!("\"{}\"", f.revision(task).await))
        .json(
            &json!({"decision": {"type": "answer", "outcome": "could-not-test",
                                    "publicReason": "The sample arrived damaged."}}),
        )
        .send()
        .await
        .unwrap();
    assert!(settled.status().is_success(), "{}", settled.status());
    casework.terminate();
    assert_eq!(casework.exit_code().await, Some(0), "{}", casework.text());
}

/// A secret of the document store that cannot be read refuses the start and
/// names its member.
#[tokio::test]
async fn casework_refuses_a_document_store_secret_it_cannot_read() {
    let f = Fixture::new().await;
    let mut casework = Program::start(&f, |runtime| {
        runtime["documentStore"]["clientAssertionKeyRef"] = json!("secret:file/absent");
    })
    .await;
    assert_eq!(casework.exit_code().await, Some(1));
    let refused = casework.text();
    assert!(
        refused.contains(
            "casework: documentStore.clientAssertionKeyRef is invalid: \
             the value it names could not be read or used"
        ),
        "{refused}"
    );
}

/// Reservations that outlive their senders do not pile up: sixteen run at
/// once, and the next sender is told to try again.
#[tokio::test]
async fn senders_who_leave_do_not_pile_up_reservations() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-many-senders").await;
    f.documents.with(|inner| inner.controls.silent = true);
    let unanswered = || {
        f.documents.with(|inner| {
            let calls = inner.calls.iter();
            calls.filter(|call| **call == "unanswered").count()
        })
    };
    let senders = futures::future::join_all((0..16).map(|_| f.attach("analyst", task, REPORT)));
    let all_reserving = async {
        while unanswered() < 16 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = senders => panic!("the store does not answer"),
        () = all_reserving => {}
    }
    let (refused, ()) = tokio::join!(f.attach("analyst", task, REPORT), async {
        // A sender that needs longer to get here waits its ten seconds.
        tokio::time::sleep(Duration::from_millis(500)).await;
        pass(11).await;
    });
    refused.refused(503, "review.file-store-unavailable");
    assert_eq!(unanswered(), 16, "the store was not asked again");

    // Each call ends at its own time limit and makes room.
    pass(30).await;
    f.documents.with(|inner| inner.controls.silent = false);
    f.attach("analyst", task, REPORT).await.ok();
    assert_eq!(f.files().await, (1, 0));
}

/// Someone who may not see a task gets the answer for a task that does not
/// exist, with and without a source profile.
#[tokio::test]
async fn a_task_outside_the_queue_looks_like_one_that_does_not_exist() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-outside").await;
    let headers = [
        ("content-type", "application/pdf".to_owned()),
        ("content-length", REPORT.len().to_string()),
        ("registry-content-digest", digest(REPORT)),
    ];
    let profile = ("registry-source-profile", "reviewer".to_owned());
    for who in ["lead", "officer"] {
        for task in [task, Uuid::new_v4()] {
            for (method, path) in [
                ("GET", file_path(task)),
                ("DELETE", file_path(task)),
                ("GET", content_path(task)),
                ("GET", shown_path(task)),
                ("PUT", file_path(task)),
            ] {
                let sent = method == "PUT";
                let mut extra = vec![profile.clone()];
                extra.extend(sent.then_some(headers.clone()).into_iter().flatten());
                let body = Body::from(if sent { REPORT } else { &[] });
                f.call(who, method, &path, &extra, body)
                    .await
                    .refused(404, "request.not-found");
            }
        }
    }
}

/// An upload that was overtaken names nothing: the document it reserved may
/// already wait for its removal.
#[tokio::test]
async fn an_overtaken_upload_names_no_file_that_waits_for_removal() {
    let f = Fixture::new().await;
    for replaced in [false, true] {
        let (_, task) = f.held(&format!("lot-overtaken-{replaced}")).await;
        let before = f.files().await;
        let pause = Arc::new(document_store::Pause::default());
        f.documents
            .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));
        let (slow, gone) = tokio::join!(f.attach("analyst", task, REPORT), async {
            pause.reached.notified().await;
            let gone = f.attach("analyst", task, REPORT).await.ok().json();
            if replaced {
                f.attach("analyst", task, OTHER_REPORT).await.ok();
            } else {
                f.call("analyst", "DELETE", &file_path(task), &[], Body::empty())
                    .await
                    .ok();
            }
            pause.go.notify_one();
            document_id(&gone["file"])
        });
        slow.refused(409, "review.file-not-attached");
        assert_eq!(
            f.files().await,
            (before.0 + i64::from(replaced), before.1 + 1),
            "the removal waits and nothing else changed"
        );

        // Sending the file again is a new attachment with its own document.
        let again = f.attach("analyst", task, REPORT).await.ok().json();
        assert_ne!(document_id(&again["file"]), gone);
        f.retry_removals_now().await;
        f.service.erase_released_review_files().await.unwrap();
        assert_eq!(f.documents.status(gone), "erased");
        assert_eq!(f.documents.status(document_id(&again["file"])), "ready");
        assert_eq!(
            f.get("analyst", &content_path(task)).await.ok().body,
            REPORT
        );
    }
}

/// On a real connection a server that answers without reading the file closes
/// it on a sender that still writes, and the answer is lost.
#[tokio::test]
async fn an_overtaken_sender_of_a_large_file_reads_the_refusal() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let f = Fixture::new().await;
    let (_, task) = f.held("lot-large").await;
    let large = vec![b'x'; 8 << 20];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = f.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let pause = Arc::new(document_store::Pause::default());
    f.documents
        .with(|inner| inner.controls.pause_reservation = Some(Arc::clone(&pause)));

    let head = format!(
        "PUT {} HTTP/1.1\r\nhost: {address}\r\nconnection: close\r\n\
         authorization: Bearer {}\r\ncontent-type: application/pdf\r\n\
         content-length: {}\r\nregistry-content-digest: {}\r\n\r\n",
        file_path(task),
        f.token("analyst"),
        large.len(),
        digest(&large),
    );
    let sending = async {
        let mut connection = tokio::net::TcpStream::connect(address).await?;
        connection.write_all(head.as_bytes()).await?;
        connection.write_all(&large).await?;
        let mut answer = String::new();
        connection.read_to_string(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    let (answer, ()) = tokio::join!(sending, async {
        pause.reached.notified().await;
        f.attach("analyst", task, OTHER_REPORT).await.ok();
        pause.go.notify_one();
    });
    let answer = answer.expect("the sender writes the whole file and reads the answer");
    assert!(answer.starts_with("HTTP/1.1 409 "), "{answer}");
    assert!(answer.contains("review.file-not-attached"), "{answer}");
}

#[tokio::test]
async fn an_opening_the_store_refuses_or_alters_releases_no_byte() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-altered").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();

    // The verifier was replaced after the case was settled: the result still
    // names the file, and opening is refused with what the reader can do.
    f.documents.set_status(document_id(&file), "suspended");
    let refused = f.get("requester", &result_path(request)).await;
    refused.refused(409, "review.file-not-ready");
    assert!(
        refused.json()["detail"]
            .as_str()
            .unwrap()
            .contains("try again later"),
        "{}",
        refused.json()
    );
    assert_eq!(
        f.get(
            "requester",
            &format!("/v1/review-requests/{request}/result")
        )
        .await
        .ok()
        .json()["result"]["report"],
        file
    );
    f.documents.set_status(document_id(&file), "ready");

    let logs = CapturedDiagnosticLogs::default();
    let subscriber = logs.subscriber();
    // One byte differs, at the same length.
    let mut altered = REPORT.to_vec();
    altered[10] ^= 1;
    f.documents
        .with(|inner| inner.controls.substitute = Some(altered.clone()));
    let refused = f
        .get("requester", &result_path(request))
        .with_subscriber(subscriber)
        .await;
    refused.refused(503, "review.file-store-unavailable");
    assert!(
        logs.text().contains("do not match the file's digest"),
        "{}",
        logs.text()
    );
    assert!(f.released().is_empty());
    f.documents.with(|inner| inner.controls.substitute = None);
    assert_eq!(
        f.get("requester", &result_path(request)).await.ok().body,
        REPORT
    );
}

#[tokio::test]
async fn casework_sends_no_byte_to_a_store_that_names_another_custodian() {
    let f = Fixture::new().await;
    let (_, task) = f.held("lot-custodian").await;
    f.documents
        .with(|inner| inner.controls.another_custodian = true);
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    assert_eq!(f.files().await, (0, 0));
    f.documents
        .with(|inner| assert_eq!(inner.calls, ["reserve"]));

    // The operator corrects the policy of the store. The reservation that was
    // lost to the other custodian takes no byte while it is open, and does not
    // stand in the way once it has lapsed.
    f.documents
        .with(|inner| inner.controls.another_custodian = false);
    f.attach("analyst", task, REPORT)
        .await
        .refused(503, "review.file-store-unavailable");
    f.documents.with(|inner| {
        assert_eq!(inner.calls, ["reserve", "reserve"]);
        inner.controls.reservations_lapsed = true;
    });
    let attached = f.attach("analyst", task, REPORT).await.ok().json();
    assert_eq!(attached["status"], "ready");
    f.documents.with(|inner| {
        assert_eq!(inner.documents.len(), 2);
        for (id, document) in &inner.documents {
            let named = *id == document_id(&attached["file"]);
            assert_eq!(document.content.is_some(), named);
            assert_eq!(document.another_custodian, !named);
        }
    });
}

#[tokio::test]
async fn a_file_no_result_names_is_removed_however_the_case_ends() {
    let f = Fixture::new().await;
    // Taken off again, settled without it, and cancelled.
    let (_, removed) = f.held("lot-removed").await;
    let one = f.attach("analyst", removed, REPORT).await.ok().json()["file"].clone();
    for _ in 0..2 {
        let answer = f
            .call("analyst", "DELETE", &file_path(removed), &[], Body::empty())
            .await;
        assert_eq!(answer.status, 204, "taking it off twice is one state");
    }
    f.get("analyst", &file_path(removed))
        .await
        .refused(404, "request.not-found");
    let (_, unnamed) = f.held("lot-unnamed").await;
    let two = f.attach("analyst", unnamed, REPORT).await.ok().json()["file"].clone();
    f.could_not_test(unnamed).await;
    let (cancelled, task) = f.held("lot-cancelled").await;
    let three = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.cancel(cancelled, "lot-cancelled").await;
    assert_eq!(f.files().await, (0, 3));
    f.get("requester", &result_path(cancelled))
        .await
        .refused(404, "request.not-found");

    // A store that is down is asked once in a pass, and every removal stays
    // listed and counted.
    f.documents.with(|inner| {
        inner.controls.down = true;
        inner.calls.clear();
    });
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 0);
    assert_eq!(f.files().await, (0, 3));
    f.documents.with(|inner| assert_eq!(inner.calls, ["erase"]));
    let metrics = registry_casework::scrape_for_test(
        f.store.clone(),
        registry_platform_metrics::ScrapeDeadline::from(std::time::Instant::now()),
    )
    .await;
    assert!(
        metrics.contains("\ncasework_pending_file_deletions 3\n"),
        "{metrics}"
    );
    // A removal that is not due yet is not asked for.
    f.documents.with(|inner| inner.controls.down = false);
    f.db.execute(
        "UPDATE casework_review_file_erasures SET next_attempt_at=now()+interval '1 hour'",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 0);
    // A store that does not know a document has not removed it: Casework may
    // be calling it under another account. The pass goes on to the others.
    f.retry_removals_now().await;
    f.db.execute(
        "UPDATE casework_review_file_erasures
            SET next_attempt_at=now()-interval '1 minute' WHERE document_id=$1",
        &[&document_id(&one)],
    )
    .await
    .unwrap();
    let hidden = f
        .documents
        .with(|inner| inner.documents.remove(&document_id(&one)).unwrap());
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 2);
    assert_eq!(f.files().await, (0, 1));
    f.documents
        .with(|inner| inner.documents.insert(document_id(&one), hidden));
    f.retry_removals_now().await;
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.files().await, (0, 0));
    for file in [one, two, three] {
        assert_eq!(f.documents.status(document_id(&file)), "erased");
    }
}

#[tokio::test]
async fn a_case_replaced_by_its_next_version_gives_up_its_file() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-replaced").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    let mut next = subject("lot-replaced");
    next["version"] = json!("2");
    next["digest"] = json!(digest(b"lot-replaced, corrected"));
    let corrected = json!({
        "policy": {"id": "seed-tests"},
        "subject": next,
        "requesterReference": "lot-replaced",
        "context": {"mode": "submitted",
                    "snapshot": {"lot": "lot-0008", "samplingVisit": "visit-3"}}
    });
    // The same version for another piece of work replaces nothing.
    let mut other_work = corrected.clone();
    other_work["work"] = json!({"procedure": "seed-export", "step": "check-lot"});
    f.send("requester", "/v1/review-requests", None, other_work)
        .await
        .ok();
    assert_eq!(f.files().await, (1, 0), "the case keeps its file");
    f.get("analyst", &content_path(task)).await.ok();

    f.send("requester", "/v1/review-requests", None, corrected)
        .await
        .ok();
    let earlier = f
        .get(
            "requester",
            &format!("/v1/review-requests/{request}/result"),
        )
        .await
        .ok()
        .json();
    assert_eq!(earlier["status"], "superseded");

    assert_eq!(f.files().await, (0, 1), "the file waits for its removal");
    f.get("requester", &result_path(request))
        .await
        .refused(404, "request.not-found");
    f.get("analyst", &content_path(task))
        .await
        .refused(404, "request.not-found");
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.files().await, (0, 0));
    assert_eq!(f.documents.status(document_id(&file)), "erased");
}

/// An upgrade can block a case that already holds a file. It takes no other,
/// its holder still reads and removes the one it has, and the file leaves with
/// the case when an operator ends it.
#[tokio::test]
async fn a_blocked_case_takes_no_file_and_gives_up_the_one_it_holds() {
    let f = Fixture::new().await;
    let (blocked, task) = f.held("lot-blocked").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    let (empty, without) = f.held("lot-blocked-empty").await;
    for request in [blocked, empty] {
        f.store_unknown_control(request).await;
    }

    f.documents.with(|inner| inner.calls.clear());
    for task in [task, without] {
        f.attach("analyst", task, OTHER_REPORT)
            .await
            .refused(409, "review.blocked");
    }
    f.documents
        .with(|inner| assert_eq!(inner.calls, Vec::<&str>::new()));
    // The block is the answer, whatever the document store says.
    for down in [false, true] {
        f.documents.with(|inner| inner.controls.down = down);
        f.settle("analyst", task, &file)
            .await
            .refused(409, "review.blocked");
    }
    f.documents.with(|inner| inner.controls.down = false);
    f.get("colleague", &content_path(task))
        .await
        .refused(404, "request.not-found");
    assert_eq!(
        f.get("analyst", &content_path(task)).await.ok().body,
        REPORT
    );

    // The operator ends it under the package that is active.
    let package = digest(b"package");
    let candidate = ActivationCandidate {
        posture: Posture::Production,
        database_id: "review-files-test",
        package_digest: &package,
        project: &f.project,
        providers: &[],
        completion_destinations: &[],
        document_store: true,
    };
    let runtime_user = f.store.current_user().await.unwrap();
    f.store
        .apply_activation(
            &runtime_user,
            &candidate,
            &ApplyRequest {
                accept_blocked: 2,
                ..ApplyRequest::default()
            },
        )
        .await
        .unwrap();
    f.store
        .cancel_blocked_review(&candidate, blocked, "OPS-1042")
        .await
        .unwrap();
    assert_eq!(f.files().await, (0, 1), "the file waits for its removal");
    f.get("requester", &result_path(blocked))
        .await
        .refused(404, "request.not-found");
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 1);
    assert_eq!(f.documents.status(document_id(&file)), "erased");
}

/// The holder of a blocked case can take a wrong file off it at once.
#[tokio::test]
async fn the_holder_takes_a_file_off_a_blocked_case() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-blocked-wrong-file").await;
    f.attach("analyst", task, REPORT).await.ok();
    f.store_unknown_control(request).await;
    let answer = f
        .call("analyst", "DELETE", &file_path(task), &[], Body::empty())
        .await;
    assert_eq!(answer.status, 204);
    assert_eq!(f.files().await, (0, 1));
}

/// A result outlives the release that recorded it, so its file stays open to
/// the producer, and on a later case, when the stored policy cannot be read.
#[tokio::test]
async fn a_result_keeps_its_file_when_its_policy_can_no_longer_be_read() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-older-policy").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();
    f.store_unknown_control(request).await;

    assert_eq!(
        f.get("requester", &result_path(request)).await.ok().body,
        REPORT
    );
    let snapshot = json!({"lot": "lot-0008", "report": file});
    let (later, shown) = f.certifying("requester", "lot-older-shown", snapshot).await;
    assert_eq!(f.get("officer", &shown_path(shown)).await.ok().body, REPORT);
    // A blocked case shows nothing: what it may show is in the policy this
    // release cannot read.
    f.store_unknown_control(later).await;
    f.get("officer", &shown_path(shown))
        .await
        .refused(409, "review.blocked");

    f.expire(request).await;
    f.service.erase_expired_reviews().await.unwrap();
    assert_eq!(f.files().await, (0, 1), "erasing the result takes its file");
}

#[tokio::test]
async fn an_erased_result_takes_its_file_and_a_waiting_removal_names_no_one() {
    let f = Fixture::new().await;
    let (request, task) = f.held("lot-erased").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();
    assert_eq!(f.service.erase_expired_reviews().await.unwrap(), 0);
    assert_eq!(f.files().await, (1, 0), "a kept result keeps its file");

    f.expire(request).await;
    f.get("requester", &result_path(request))
        .await
        .refused(410, "review.result-expired");
    f.service.erase_expired_reviews().await.unwrap();
    assert_eq!(f.files().await, (0, 1));

    // The removal waits because the store is down. What is stored, logged,
    // counted and audited for it names neither the case nor a person.
    let before = f.audit.entries().len();
    let logs = CapturedDiagnosticLogs::default();
    let subscriber = logs.subscriber_with_max_level(tracing::Level::TRACE);
    f.documents.with(|inner| inner.controls.down = true);
    f.service
        .erase_released_review_files()
        .with_subscriber(subscriber)
        .await
        .unwrap();
    let waiting: String =
        f.db.query_one(
            "SELECT string_agg(row_to_json(e)::text,'') FROM casework_review_file_erasures e",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let metrics = registry_casework::scrape_for_test(
        f.store.clone(),
        registry_platform_metrics::ScrapeDeadline::from(std::time::Instant::now()),
    )
    .await;
    f.documents.with(|inner| inner.controls.down = false);
    f.retry_removals_now().await;
    f.service.erase_released_review_files().await.unwrap();
    let audited = serde_json::to_string(&f.audit.entries()[before..]).unwrap();
    assert!(logs.text().contains("\"waiting\":1"), "{}", logs.text());
    for (place, text) in [
        ("the waiting row", waiting),
        ("the log", logs.text()),
        ("the metrics", metrics),
        ("the audit", audited),
    ] {
        for canary in [
            request.to_string(),
            task.to_string(),
            "analyst".to_owned(),
            "lot-erased".to_owned(),
            digest(REPORT),
            f.idp.issuer().to_owned(),
        ] {
            assert!(!text.contains(&canary), "{place} holds {canary}: {text}");
        }
    }
    assert_eq!(f.documents.status(document_id(&file)), "erased");
}

#[tokio::test]
async fn a_start_without_the_store_serves_every_case_that_needs_no_file() {
    let mut f = Fixture::new().await;
    let (request, task) = f.held("lot-before").await;
    let file = f.attach("analyst", task, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", task, &file).await.ok();
    let (_, open) = f.held("lot-open").await;
    f.without_document_store();

    f.get("requester", &result_path(request))
        .await
        .refused(503, "review.file-store-not-configured");
    f.get(
        "requester",
        &format!("/v1/review-requests/{request}/result"),
    )
    .await
    .ok();
    f.attach("analyst", open, REPORT)
        .await
        .refused(503, "review.file-store-not-configured");
    f.could_not_test(open).await;
    let (_, later) = f.held("lot-later").await;
    f.could_not_test(later).await;
    f.expire(request).await;
    f.service.erase_expired_reviews().await.unwrap();
    assert_eq!(f.service.erase_released_review_files().await.unwrap(), 0);
    assert_eq!(f.files().await, (0, 1), "the removal stays listed");
}

#[tokio::test]
async fn plan_and_apply_refuse_to_drop_the_store_while_a_case_needs_it() {
    let f = Fixture::new().await;
    // The package that no longer returns or shows a file. Cases stored under
    // the earlier one still do.
    let mut plain = f.project.clone();
    let [certify, test] = plain.review_policies.as_mut_slice() else {
        panic!("the example has two policies");
    };
    certify.display_schema["properties"]
        .as_object_mut()
        .unwrap()
        .remove("report");
    certify.version = "2".to_owned();
    let schema = test.result_schema.as_mut().unwrap();
    schema["properties"]
        .as_object_mut()
        .unwrap()
        .remove("report");
    schema["required"]
        .as_array_mut()
        .unwrap()
        .retain(|name| name != "report");
    test.version = "2".to_owned();
    plain.check().unwrap();
    let digest = digest(b"package");
    let candidate = |project, document_store| ActivationCandidate {
        posture: Posture::Production,
        database_id: "review-files-test",
        package_digest: &digest,
        project,
        providers: &[],
        completion_destinations: &[],
        document_store,
    };
    let refusals = |plan: registry_casework::ActivationPlan| {
        plan.refusals
            .into_iter()
            .map(|refusal| (refusal.code, refusal.path, refusal.message))
            .collect::<Vec<_>>()
    };
    let store_refusal = |refusals: Vec<(String, String, String)>| {
        let [(code, path, message)] = refusals.as_slice() else {
            panic!("one refusal: {refusals:?}");
        };
        assert_eq!(code, "casework.activation.document-store-missing");
        assert_eq!(path, "runtime.yaml:/documentStore");
        assert!(message.contains("Add the block"), "{message}");
        message.clone()
    };

    // A package that returns or shows a file needs the block even in a new
    // database.
    let asked = f
        .store
        .plan_activation(&candidate(&f.project, false))
        .await
        .unwrap();
    let message = store_refusal(refusals(asked));
    assert!(
        message.contains("review policy certify-seed-lots"),
        "{message}"
    );
    let connected = f
        .store
        .plan_activation(&candidate(&f.project, true))
        .await
        .unwrap();
    assert_eq!(refusals(connected), []);

    // One open case, one settled with its file, one removal that waits.
    let (_, settled) = f.held("lot-settled").await;
    let file = f.attach("analyst", settled, REPORT).await.ok().json()["file"].clone();
    f.settle("analyst", settled, &file).await.ok();
    let (_, open) = f.held("lot-still-open").await;
    f.attach("analyst", open, REPORT).await.ok();
    f.attach("analyst", open, OTHER_REPORT).await.ok();
    // A case this release cannot run still holds its file.
    f.store_unknown_control(f.request_of(open).await).await;
    let dropped = f
        .store
        .plan_activation(&candidate(&plain, false))
        .await
        .unwrap();
    let message = store_refusal(refusals(dropped));
    assert!(
        message.contains(
            "1 open case(s) return or show a file, 1 settled case(s) name one and 1 file deletion(s) are waiting"
        ),
        "{message}"
    );
    match f
        .store
        .apply_activation(
            "casework_runtime",
            &candidate(&plain, false),
            &ApplyRequest::default(),
        )
        .await
    {
        Err(ActivationError::Refused(refused)) => {
            assert_eq!(
                refused[0].code,
                "casework.activation.document-store-missing"
            );
        }
        other => panic!("apply refuses: {other:?}"),
    }
    let kept = f
        .store
        .plan_activation(&candidate(&plain, true))
        .await
        .unwrap();
    assert_eq!(refusals(kept), []);

    // Nothing needs it any more, so the block may go.
    f.cancel(f.request_of(open).await, "lot-still-open").await;
    f.expire(f.request_of(settled).await).await;
    f.service.erase_expired_reviews().await.unwrap();
    f.service.erase_released_review_files().await.unwrap();
    assert_eq!(f.files().await, (0, 0));
    let free = f
        .store
        .plan_activation(&candidate(&plain, false))
        .await
        .unwrap();
    assert_eq!(refusals(free), []);
}

/// One start of a [`Deployment`] inside the test, held or ordinary.
struct Served {
    log: CapturedDiagnosticLogs,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), registry_casework::RuntimeError>>,
}

impl Served {
    async fn start(deployment: &Deployment, held: bool) -> Self {
        let mut inputs = registry_casework::StartupInputs::load(
            &deployment.runtime,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        if held {
            inputs = inputs.without_sending();
        }
        let log = CapturedDiagnosticLogs::default();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(
            inputs
                .serve_until(async {
                    let _ = stopped.await;
                })
                .with_subscriber(log.subscriber()),
        );
        let client = registry_platform_httputil::reqwest_client();
        tokio::time::timeout(Duration::from_secs(30), async {
            let ready = format!("{}/ready", deployment.url);
            while !matches!(client.get(&ready).send().await, Ok(answer) if answer.status().is_success())
            {
                assert!(!task.is_finished(), "Casework stopped before serving");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Casework is ready");
        Self { log, stop, task }
    }

    /// The background work the start named, in the order it named it.
    fn workers(&self) -> String {
        self.log
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find_map(|line| Some(line["fields"]["workers"].as_str()?.to_owned()))
            .expect("the start names its background work")
    }

    /// The work the start warned it holds back, if it holds any.
    fn waiting(&self) -> Option<String> {
        self.log
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["level"] == "WARN")
            .find_map(|line| Some(line["fields"]["waiting"].as_str()?.to_owned()))
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("Casework stops")
            .unwrap()
            .expect("a requested stop is clean");
    }
}

/// Every completion delivery, file removal, clock and clock effect, as stored.
async fn stored_work(f: &Fixture) -> String {
    f.db.query_one(
        "SELECT concat(
            (SELECT jsonb_agg(to_jsonb(row) ORDER BY request_id)
               FROM casework_review_completion_outbox AS row),
            (SELECT jsonb_agg(to_jsonb(row)) FROM casework_review_file_erasures AS row),
            (SELECT jsonb_agg(to_jsonb(row)) FROM casework_review_clock_occurrences AS row),
            (SELECT jsonb_agg(to_jsonb(row)) FROM casework_review_clock_effects AS row))",
        &[],
    )
    .await
    .unwrap()
    .get(0)
}

/// Three periods of the maintenance and the file deletion, each with time for
/// its database work.
async fn three_periods() {
    for _ in 0..3 {
        pass(2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// A start without sending delivers no result, removes no file and fires no
/// clock while people work on. The next ordinary start does each once.
#[tokio::test]
async fn a_start_without_sending_keeps_results_files_and_clocks_until_an_ordinary_start() {
    let receiver = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(wiremock::ResponseTemplate::new(202))
        .mount(&receiver)
        .await;
    let mut f = Fixture::new().await;
    let mut project = serde_json::to_value(&f.project).unwrap();
    project["trustedProducers"]["requester"]["completion"] =
        json!({"destinationId": "seed-results", "recipientBinding": "seed-certification"});
    project["queues"]["overdue"] = json!({"label": "Overdue seed tests"});
    project["reviewPolicies"]["seed-tests"]["clocks"] = json!(["deadline"]);
    project["calendars"] = json!({"office": {
        "timezone": "UTC", "holidaySet": "office-holidays",
        "workingWeekdays": ["monday", "tuesday", "wednesday", "thursday", "friday"]}});
    project["clocks"] = json!({"deadline": {
        "type": "stage", "anchor": {"type": "stage-entered"}, "calendar": "office",
        "after": {"workingDays": 1}, "dueTime": "17:00",
        "steps": [{"id": "overdue", "because": "The deadline passed", "at": "due",
                   "action": {"reassign": {"queue": "overdue"}}}]}});
    f.project = CaseworkProject::from_slice(&serde_json::to_vec(&project).unwrap()).unwrap();
    f.project.check().expect("the project is valid");
    f.restart().await;
    f.db.batch_execute(
        "INSERT INTO casework_queue_service(queue_id,team_id,revision)
         VALUES('overdue','laboratory',1)",
    )
    .await
    .unwrap();

    // A result to deliver, the file its case gave up, and a passed deadline.
    let (settled, task) = f.held("lot-settled").await;
    f.attach("analyst", task, REPORT).await.ok();
    f.could_not_test(task).await;
    assert_eq!(f.files().await, (0, 1));
    let (_, late) = f.case("lot-late").await;
    f.db.execute(
        "UPDATE casework_review_clock_occurrences
            SET anchor_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
          WHERE task_id=$1",
        &[&late],
    )
    .await
    .unwrap();
    f.service
        .create_holiday_revision(
            &ActorContext {
                principal: IssuerPrincipal {
                    issuer: f.idp.issuer(),
                    subject: "administrator".to_owned(),
                },
                profile_id: "administrator".to_owned(),
                role: CaseworkActsAs::Administrator,
            },
            &HolidaySetDocument {
                holiday_set: "office-holidays".to_owned(),
                revision: 1,
                dates: Vec::new(),
            },
            "publish-office-holidays",
        )
        .await
        .unwrap();
    let (_, other) = f.case("lot-while-held").await;

    let metrics_port = ReservedPort::new();
    let metrics = metrics_port.address();
    let deployment = Deployment::apply(&f, |runtime| {
        runtime["destinations"] = json!({"hooks": {"seed-results": {
            "url": format!("{}/results", receiver.uri()),
            "hmacSha256KeyRef": "secret:file/completion-key"}}});
        runtime["metricsListener"] = json!({"bind": metrics.to_string()});
    })
    .await;
    let scrape = || async {
        let answer = registry_platform_httputil::reqwest_client()
            .get(format!("http://{metrics}/metrics"))
            .send()
            .await
            .unwrap();
        answer.text().await.unwrap()
    };
    let erasures = || {
        f.documents
            .with(|inner| inner.calls.iter().filter(|call| **call == "erase").count())
    };
    let before = stored_work(&f).await;
    let held = Served::start(&deployment, true).await;
    three_periods().await;
    assert_eq!(receiver.received_requests().await.unwrap().len(), 0);
    assert_eq!(erasures(), 0);
    assert_eq!(stored_work(&f).await, before, "the work stays");
    let claimed = registry_platform_httputil::reqwest_client()
        .post(format!("{}/v1/review-tasks/{other}/claim", deployment.url))
        .bearer_auth(&deployment.analyst)
        .header("idempotency-key", "claimed-while-held")
        .header("if-match", format!("\"{}\"", f.revision(other).await))
        .send()
        .await
        .unwrap();
    assert_eq!(claimed.status().as_u16(), 200);
    assert_eq!(held.workers(), "file reservations");
    assert_eq!(
        held.waiting().as_deref(),
        Some("maintenance, file deletion, review completion delivery")
    );
    assert!(scrape().await.contains("\ncasework_sending_held 1\n"));
    held.stop().await;

    let ordinary = Served::start(&deployment, false).await;
    let effects = || async {
        f.db.query_one("SELECT count(*) FROM casework_review_clock_effects", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        while receiver.received_requests().await.unwrap().is_empty()
            || f.files().await != (0, 0)
            || effects().await == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the ordinary start delivers, removes and applies the deadline");
    // So that a second time would show.
    three_periods().await;
    assert_eq!(
        ordinary.workers(),
        "maintenance, file deletion, file reservations, review completion delivery"
    );
    assert_eq!(ordinary.waiting(), None);
    assert!(scrape().await.contains("\ncasework_sending_held 0\n"));
    ordinary.stop().await;
    let received = receiver.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    let completion: Value = received[0].body_json().unwrap();
    assert_eq!(completion["requestId"], settled.to_string());
    assert_eq!(erasures(), 1);
    assert_eq!(effects().await, 1);
}

#[tokio::test]
async fn named_files_are_independent_exact_versions_under_one_decision() {
    let mut f = Fixture::new().await;
    let policy = f
        .project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "seed-tests")
        .unwrap();
    let schema = policy.result_schema.as_mut().unwrap();
    schema["properties"]["pages"] = json!({"type":"array","minItems":1,"maxItems":2,
        "items":{"x-registry-file":{"mediaTypes":["application/pdf"],"maximumBytes":128}}});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("pages"));
    f.restart().await;
    let (request, task) = f.held("several").await;
    async fn upload(f: &Fixture, task: Uuid, field: &str, index: usize, bytes: &[u8]) -> Answer {
        f.call(
            "analyst",
            "PUT",
            &file_path(task),
            &[
                ("content-type", "application/pdf".into()),
                ("content-length", bytes.len().to_string()),
                ("registry-content-digest", digest(bytes)),
                ("registry-review-file-field", field.into()),
                ("registry-review-file-index", index.to_string()),
            ],
            Body::from(bytes.to_vec()),
        )
        .await
    }
    assert!(f
        .attach("analyst", task, REPORT)
        .await
        .status
        .is_client_error());
    assert!(upload(&f, task, "report", 1, REPORT)
        .await
        .status
        .is_client_error());
    assert!(upload(&f, task, "pages", 2, REPORT)
        .await
        .status
        .is_client_error());
    assert!(upload(&f, task, "pages", 0, &[b'x'; 129])
        .await
        .status
        .is_client_error());
    let report = upload(&f, task, "report", 0, REPORT).await.ok().json()["file"].clone();
    let old = upload(&f, task, "pages", 0, OTHER_REPORT).await.ok().json()["file"].clone();
    let page = upload(&f, task, "pages", 1, OTHER_REPORT).await.ok().json()["file"].clone();
    assert_ne!(old, page);
    f.restart().await;
    let newer = upload(&f, task, "pages", 0, REPORT).await.ok().json()["file"].clone();
    assert_ne!(report, newer);
    assert_eq!(
        upload(&f, task, "pages", 0, REPORT).await.ok().json()["file"],
        newer
    );
    for invalid in [
        json!([old, page]),
        json!([page, newer]),
        json!([newer, newer]),
        json!([report, page]),
    ] {
        let mut sign = decision(&report);
        sign["decision"]["result"]["pages"] = invalid;
        let response = f
            .send(
                "analyst",
                &format!("/v1/review-tasks/{task}/decisions"),
                Some(f.revision(task).await),
                sign,
            )
            .await;
        assert!(response.status.is_client_error());
    }
    let mut sign = decision(&report);
    sign["decision"]["result"]["pages"] = json!([newer, page]);
    f.send(
        "analyst",
        &format!("/v1/review-tasks/{task}/decisions"),
        Some(f.revision(task).await),
        sign,
    )
    .await
    .ok();
    assert!(!f
        .get("requester", &result_path(request))
        .await
        .status
        .is_success());
    for (file, bytes) in [(&newer, REPORT), (&report, REPORT), (&page, OTHER_REPORT)] {
        let version = [(
            "registry-review-file-version",
            file["versionId"].as_str().unwrap().to_owned(),
        )];
        assert_eq!(
            f.call(
                "requester",
                "GET",
                &result_path(request),
                &version,
                Body::empty()
            )
            .await
            .ok()
            .body,
            bytes
        );
        assert_eq!(
            f.call(
                "other-requester",
                "GET",
                &result_path(request),
                &version,
                Body::empty()
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        f.call(
            "requester",
            "GET",
            &result_path(request),
            &[(
                "registry-review-file-version",
                old["versionId"].as_str().unwrap().into()
            )],
            Body::empty()
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn only_the_next_holder_can_inspect_and_cosign_the_prior_signed_file() {
    let mut f = Fixture::new().await;
    let policy = f
        .project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "certify-seed-lots")
        .unwrap();
    policy.stages[0].required_approvals = 2;
    policy
        .outcomes
        .iter_mut()
        .find(|o| o.id == "certified")
        .unwrap()
        .result_required = true;
    policy.result_schema = Some(json!({"type":"object","additionalProperties":false,
    "required":["number","report"],"properties":{
      "number":{"type":"integer","minimum":1,"maximum":99},
      "report":{"x-registry-file":{"mediaTypes":["application/pdf"],"maximumBytes":256}}
    }}));
    f.restart().await;
    let accepted=f.send("requester","/v1/review-requests",None,json!({
        "policy":{"id":"certify-seed-lots"},"subject":subject("cosign"), "requesterReference":"cosign",
        "context":{"mode":"submitted", "snapshot":{"lot":"lot-a"}}
    })).await.ok().json();
    let request: Uuid = serde_json::from_value(accepted["requestId"].clone()).unwrap();
    let slots =
        f.db.query(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY slot",
            &[&request],
        )
        .await
        .unwrap();
    let (a, b) = (slots[0].get::<_, Uuid>(0), slots[1].get::<_, Uuid>(0));
    f.claim("officer", a).await;
    let report = f.attach("officer", a, REPORT).await.ok().json()["file"].clone();
    let form = json!({"number":42,"report":report});
    let sign = json!({"decision":{"type":"approve-form","outcome":"certified","result":form}});
    f.send(
        "officer",
        &format!("/v1/review-tasks/{a}/decisions"),
        Some(f.revision(a).await),
        sign.clone(),
    )
    .await
    .ok();
    let headers = [(
        "registry-review-file-version",
        report["versionId"].as_str().unwrap().into(),
    )];
    let path = format!("/v1/review-tasks/{b}/context");
    assert!(!f
        .call(
            "second-officer",
            "GET",
            &content_path(b),
            &headers,
            Body::empty()
        )
        .await
        .status
        .is_success());
    let before = f.get("second-officer", &path).await;
    assert!(!before.status.is_success() || before.json().get("signedForm").is_none());
    f.restart().await;
    f.claim("second-officer", b).await;
    let ctx = f.get("second-officer", &path).await.ok().json();
    assert_eq!(
        ctx["signedForm"],
        json!({"outcome":"certified","result":form})
    );
    assert_eq!(
        f.call(
            "second-officer",
            "GET",
            &content_path(b),
            &headers,
            Body::empty()
        )
        .await
        .ok()
        .body,
        REPORT
    );
    let alternative = f
        .attach("second-officer", b, OTHER_REPORT)
        .await
        .ok()
        .json()["file"]
        .clone();
    let mut wrong = sign.clone();
    wrong["decision"]["result"]["report"] = alternative;
    assert!(f
        .send(
            "second-officer",
            &format!("/v1/review-tasks/{b}/decisions"),
            Some(f.revision(b).await),
            wrong
        )
        .await
        .status
        .is_client_error());
    f.send(
        "second-officer",
        &format!("/v1/review-tasks/{b}/decisions"),
        Some(f.revision(b).await),
        sign,
    )
    .await
    .ok();
    assert_eq!(
        f.call(
            "requester",
            "GET",
            &result_path(request),
            &headers,
            Body::empty()
        )
        .await
        .ok()
        .body,
        REPORT
    );
    assert!(!f
        .call(
            "second-officer",
            "GET",
            &content_path(b),
            &headers,
            Body::empty()
        )
        .await
        .status
        .is_success());
    assert_eq!(f.files().await, (1, 1));
}

#[tokio::test]
async fn correction_and_refusal_files_belong_to_the_person_declaring_that_outcome() {
    for kind in ["changes-requested", "reject"] {
        let mut f = Fixture::new().await;
        let policy = f
            .project
            .review_policies
            .iter_mut()
            .find(|p| p.id == "certify-seed-lots")
            .unwrap();
        policy.stages[0].required_approvals = 2;
        for outcome in &mut policy.outcomes {
            if outcome.id == "refused" && kind == "changes-requested" {
                outcome.settlement =
                    registry_casework_core::ReviewOutcomeSettlement::ChangesRequested;
            }
            outcome.result_required = true;
        }
        policy.result_schema = Some(json!({"type":"object","additionalProperties":false,
          "required":["attachment"],"properties":{
          "attachment":{"x-registry-file":{"mediaTypes":["application/pdf"],"maximumBytes":256}}
        }}));
        f.restart().await;
        let accepted=f.send("requester","/v1/review-requests",None,json!({
           "policy":{"id":"certify-seed-lots"},"subject":subject("revision"),"requesterReference":"revision",
           "context":{"mode":"submitted", "snapshot":{"lot":"lot-a"}}
        })).await.ok().json();
        let request: Uuid = serde_json::from_value(accepted["requestId"].clone()).unwrap();
        let slots =
            f.db.query(
                "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY slot",
                &[&request],
            )
            .await
            .unwrap();
        let (a, b) = (slots[0].get::<_, Uuid>(0), slots[1].get::<_, Uuid>(0));
        f.claim("officer", a).await;
        let offered = f.attach("officer", a, REPORT).await.ok().json()["file"].clone();
        f.send("officer",&format!("/v1/review-tasks/{a}/decisions"),Some(f.revision(a).await),
            json!({"decision":{"type":"approve-form","outcome":"certified","result":{"attachment":offered}}}))
            .await.ok();
        f.claim("second-officer", b).await;
        let counter = |file: &Value| {
            json!({"decision":{"type":kind,"outcome":"refused",
            "reason":"internal", "publicReason":"Update your report","result":{"attachment":file}}})
        };
        let path = format!("/v1/review-tasks/{b}/decisions");
        assert!(f
            .send(
                "second-officer",
                &path,
                Some(f.revision(b).await),
                counter(&offered)
            )
            .await
            .status
            .is_client_error());
        let attached = f.attach("second-officer", b, REPORT).await.ok().json()["file"].clone();
        assert_ne!(attached, offered);
        f.send(
            "second-officer",
            &path,
            Some(f.revision(b).await),
            counter(&attached),
        )
        .await
        .ok();
        let settled = f
            .get(
                "requester",
                &format!("/v1/review-requests/{request}/result"),
            )
            .await
            .ok()
            .json();
        assert_eq!(
            settled["status"],
            if kind == "reject" { "rejected" } else { kind }
        );
        assert_eq!(settled["result"]["attachment"], attached);
        assert!(settled.get("reason").is_none());
        let file = result_path(request);
        assert_eq!(
            f.call(
                "requester",
                "GET",
                &file,
                &[(
                    "registry-review-file-version",
                    offered["versionId"].as_str().unwrap().into()
                )],
                Body::empty()
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            f.call(
                "requester",
                "GET",
                &file,
                &[(
                    "registry-review-file-version",
                    attached["versionId"].as_str().unwrap().into()
                )],
                Body::empty()
            )
            .await
            .ok()
            .body,
            REPORT
        );
    }
}
