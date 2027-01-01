// SPDX-License-Identifier: Apache-2.0
//! Native Casework client, service and PostgreSQL. Only the identity provider
//! and the independent Registry Record endpoint are loopback test fixtures.
use super::*;
use axum::response::IntoResponse;

fn application(idp: &MockIdp) -> CaseworkProject {
    let mut project = CaseworkProject::read(
        "casework.yaml",
        include_bytes!("../../../../products/casework/fixtures/formal-return/casework.yaml"),
    )
    .unwrap()
    .value;
    project.check().expect("signed formal return policy");
    let producer = &mut project.trusted_producers[0];
    producer.issuer = idp.issuer();
    producer.trusted_initiator_issuer = Some(idp.issuer());
    project
}

fn initial(idp: &MockIdp, project: &CaseworkProject) -> ReviewWorkSubmission {
    let mut work = independent_work(idp, None);
    work.request.policy = project
        .compile_policy("application")
        .unwrap()
        .binding()
        .into();
    work.request.first_submitted_at =
        Some(chrono::DateTime::from_timestamp(1_750_000_000, 0).unwrap());
    work.request.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"venue":"Hall","day":"2027-06-01","category":"open"},"returnReview":{"version":1}}),
    };
    work
}

#[tokio::test]
async fn formal_return_without_an_owner_read_admits_no_ordinary_or_opaque_work() {
    let idp = MockIdp::start().await;
    let project = application(&idp);
    let work = initial(&idp, &project);
    let (app, _, _, _, _, _, db) = app_with_project(&idp, project).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    assert!(client
        .work_review_policy(auth(), "application")
        .await
        .is_err());
    assert!(client
        .create_or_recover_review_work(auth(), "work", &work, &digest)
        .await
        .is_err());
    let mut plain = work.request;
    let ReviewContext::Submitted { snapshot } = &mut plain.context else {
        unreachable!()
    };
    *snapshot = snapshot["display"].take();
    assert!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, "plain", &json!(plain))
            .await
            .status()
            .is_client_error()
    );
    assert_eq!(
        db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    server.abort();
}

fn return_body() -> Value {
    json!({"version":1,"corrections":[
        {"code":"venue","instruction":"Give the full venue name."},
        {"code":"day","instruction":"Correct the date.","example":"2027-06-02"}
    ]})
}

fn send_back() -> ReviewTaskDecisionRequest {
    ReviewTaskDecisionRequest {
        decision: DecisionKind::ChangesRequested {
            outcome: "revise".into(),
            reason: Some("Internal review note".into()),
            public_reason: None,
            result: Some(return_body()),
        },
    }
}

fn registry_revision() -> ContentDigest {
    ContentDigest::for_bytes(b"events")
}
fn record_contract(trusted_replacement: bool) -> Value {
    let names = [
        "venue",
        "day",
        "category",
        "hidden",
        "replacesRevision",
        "issuer",
        "claim",
        "person",
        "filedAt",
    ];
    let ids = names.map(|name| name.to_ascii_lowercase());
    let fields = names.iter().zip(&ids).map(|(name, id)| json!({
        "id":id,"apiName":name,"label":"Filed field",
        "schema":{"type":if *name=="replacesRevision"{"integer"}else{"string"}},
        "required":*name!="replacesRevision","nullable":*name=="replacesRevision","readOnly":false,"removable":false
    })).collect::<Vec<_>>();
    let descriptor = ContentDigest::for_bytes(
        &canonical_bytes(&json!({"version":1,"fields":["issuer","claim","person","filedAt"]}))
            .unwrap(),
    );
    let mut trusted = vec![descriptor];
    if trusted_replacement {
        trusted.push(ContentDigest::for_bytes(&canonical_bytes(&json!({
            "version":1,"fields":["issuer","claim","person","filedAt"],"previousRevision":"replacesRevision"
        })).unwrap()));
    }
    let plots = json!({"id":"records.application.plots","method":"GET",
            "path":"/v1/records/applications/{record_id}/plots","operation":"list",
            "sourceRecordType":"application","responseRecordType":"plot",
            "accessProfile":"reader","requiredCapabilities":[],"recordTypeLabel":"Plots",
            "identifier":{"apiName":"id","location":"envelope"},"titleFields":["number"],
            "fields":[{"id":"number","apiName":"number","label":"Number","schema":{"type":"string"},
                "required":true,"nullable":false,"readOnly":false,"removable":false}],
            "readableFields":["number"],"readableRequestFields":[],"createWritableFields":[],"patchWritableFields":[],
            "selectors":[],"request":{"fieldNames":"api","queryParameters":["$select"]},
            "readPath":{"id":"plots","label":"Plots"},
            "query":{"kind":"list","selectableFields":[{"id":"number","apiName":"number"}],
                "filterableFields":[],"sortableFields":[],"allowCount":false,
                "defaultPageSize":25,"maximumPageSize":100,"maximumFilterClauses":8,"maximumInValues":16,
                "pagination":{"parameter":"cursor","responsePath":"pageInfo.nextCursor","exclusive":true},
                "temporal":null}});
    let mut contract = json!({
        "id":"events","version":"1.2.3","revision":registry_revision(),"metadataVersion":"2",
        "recordTypes":[{"id":"application","datasetIdentifier":"applications","route":"applications",
            "operations":[{"operation":"get","accessProfile":"reader"}],
            "readableFields":ids,"schema":"/v1/schemas/application"},
            {"id":"plot","datasetIdentifier":"plots","route":"plots",
            "operations":[{"operation":"list","accessProfile":"reader"}],
            "readableFields":["number"],"schema":"/v1/schemas/plot"}],
        "operations":[{"id":"records.application.get","method":"GET","path":"/v1/records/applications/{record_id}",
            "operation":"get","sourceRecordType":"application","responseRecordType":"application",
            "accessProfile":"reader","requiredCapabilities":[],"recordTypeLabel":"Applications",
            "identifier":{"apiName":"id","location":"envelope"},"titleFields":["venue"],"fields":fields,
            "readableFields":ids,"readableRequestFields":[],"createWritableFields":[],"patchWritableFields":[],
            "selectors":[],"query":null,"request":{"fieldNames":"api","queryParameters":["$select"]},
            "trustedFilingDigests":trusted}]
    });
    contract["operations"].as_array_mut().unwrap().push(plots);
    contract
}

pub(super) struct Record {
    pub(super) body: Arc<Mutex<Value>>,
    /// The plots of the filing, in the order of their keys.
    pub(super) plots: Arc<Mutex<Vec<Uuid>>>,
    trusted_replacement: Arc<AtomicBool>,
    /// The register refuses the credential of Casework.
    pub(super) refusing: Arc<AtomicBool>,
    server: tokio::task::JoinHandle<()>,
    _root: tempfile::TempDir,
}

impl Drop for Record {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Record {
    pub(super) async fn start() -> (Self, registry_casework_breg::GroupReader) {
        let body = Arc::new(Mutex::new(Value::Null));
        let trusted_replacement = Arc::new(AtomicBool::new(true));
        let content = body.clone();
        let pointer = trusted_replacement.clone();
        let plots = Arc::new(Mutex::new(Vec::<Uuid>::new()));
        let related = plots.clone();
        let refusing = Arc::new(AtomicBool::new(false));
        let sign_in = refusing.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handler = move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
            let value = content.lock().unwrap().clone();
            let attested = pointer.load(Ordering::SeqCst);
            let plots = related.lock().unwrap().clone();
            let refused = sign_in.load(Ordering::SeqCst);
            async move {
                assert!(headers.contains_key("authorization"));
                if refused {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [
                            ("content-type", "application/problem+json"),
                            ("cache-control", "no-store"),
                            (
                                "traceparent",
                                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                            ),
                        ],
                        json!({
                            "type":"https://id.registrystack.org/problems/registry-breg/authentication/refused",
                            "title":"Unauthorized","status":401,"detail":"register-detail-canary",
                            "code":"authentication.refused",
                            "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
                        })
                        .to_string(),
                    )
                        .into_response();
                }
                let mut fields = vec![
                    (
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    ),
                    ("cache-control", "no-store"),
                    ("vary", "authorization, accept"),
                ];
                let response = if uri.path() == "/v1/registry" {
                    record_contract(attested)
                } else if uri.path().ends_with("/plots") {
                    fields.push(("link",r#"<https://id.registrystack.org/profiles/registry-record/v1>; rel="profile", </v1/schemas/plot>; rel="describedby""#));
                    json!({
                        "meta":{"registryId":"events","datasetId":"plots","recordTypeId":"plot"},
                        "items":plots.iter().map(|id| json!({
                            "recordId":id,"revisionId":"1","domainData":{"number":"12"}
                        })).collect::<Vec<_>>(),
                        "pageInfo":{"nextCursor":null}
                    })
                } else {
                    assert_eq!(
                        uri.path(),
                        format!(
                            "/v1/records/applications/{}",
                            value["data"]["recordId"].as_str().unwrap()
                        )
                    );
                    fields.push(("etag", "\"breg-record-000000000001\""));
                    fields.push(("link",r#"<https://id.registrystack.org/profiles/registry-record/v1>; rel="profile", </v1/schemas/application>; rel="describedby""#));
                    value
                };
                (
                    fields
                        .into_iter()
                        .map(|(key, value)| {
                            (
                                axum::http::HeaderName::from_static(key),
                                axum::http::HeaderValue::from_static(value),
                            )
                        })
                        .collect::<axum::http::HeaderMap>(),
                    axum::Json(response),
                )
                    .into_response()
            }
        };
        let app = axum::Router::new().fallback(axum::routing::get(handler));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let secret_name =
            format!("CASEWORK_FILING_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
        env::set_var(&secret_name, Uuid::new_v4().simple().to_string());
        let root = tempfile::tempdir().unwrap();
        let resolver = SecretResolver::new([SecretProvider::Environment], root.path()).unwrap();
        let binding: registry_casework_breg::BregGroupBinding = serde_json::from_value(json!({
            "baseUrl":format!("http://{address}"),"tokenRef":format!("secret:env/{secret_name}"),
            "source":"events","registryRevision":registry_revision(),"profile":"reader","recordType":"application",
            "procedure":"service","step":"inspect","subjectFields":["venue","day","category","hidden"],
            "issuerField":"issuer","subjectField":"person","claimField":"claim","firstSubmittedAt":"filedAt"
        })).unwrap();
        (
            Self {
                body,
                plots,
                trusted_replacement,
                refusing,
                server,
                _root: root,
            },
            binding
                .reader(Arc::new(resolver), Posture::Development)
                .unwrap(),
        )
    }

    pub(super) fn file(
        &self,
        work: &mut ReviewWorkSubmission,
        revision: u64,
        replacement: u64,
        hidden: &str,
    ) {
        let ReviewContext::Submitted { snapshot } = &work.request.context else {
            unreachable!()
        };
        let mut fields = snapshot["display"].clone();
        fields["hidden"] = json!(hidden);
        let subject = &mut work.request.subject;
        subject.version = revision.to_string();
        let mut facts = fields.clone();
        facts["recordId"] = json!(subject.id);
        facts["revision"] = json!(revision);
        subject.digest = ContentDigest::for_bytes(&canonical_bytes(&facts).unwrap());
        fields["replacesRevision"] = json!((replacement > 0).then_some(replacement));
        let initiator = work.request.initiator.as_ref().unwrap();
        fields["issuer"] = json!(initiator.issuer);
        fields["claim"] = json!(initiator.principal_claim);
        fields["person"] = json!(initiator.subject);
        fields["filedAt"] = json!(work.request.first_submitted_at);
        *self.body.lock().unwrap() = json!({
            "meta":{"registryId":"events","datasetId":"applications","recordTypeId":"application"},
            "data":{"recordId":subject.id,"revisionId":subject.version,"domainData":fields}
        });
    }
}
async fn take(client: &CaseworkClient, staff: &BearerToken, request: Uuid) -> ReviewTask {
    let auth = || CaseworkAuth::new(staff, "staff");
    let list = client
        .review_tasks(auth(), &ReviewStaffingQuery::default())
        .await
        .unwrap()
        .value;
    let task = list
        .items
        .iter()
        .find(|t| t.request_id == request)
        .expect("pending stage");
    client
        .claim_review_task(auth(), task.task_id, task.revision, "open")
        .await
        .unwrap()
        .value
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Ordinary,
    Target,
    Hidden,
    Gap,
    Revoked,
    Erased,
    Capped,
}

async fn exercise(change: Change) {
    let idp = MockIdp::start().await;
    let mut project = application(&idp);
    let policy = &mut project.review_policies[0];
    if change != Change::Ordinary {
        policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
        policy.correctable = vec!["venue".into(), "day".into()];
    }
    if change == Change::Capped {
        policy.display_schema["x-registry-office"]["formalReturn"]["limit"] =
            json!({"maximumReturns":1,"escalationQueue":"escalation"});
    }
    project.check().expect("office policy");
    let mut work = initial(&idp, &project);
    let (_, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    db.batch_execute("INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES ('escalation','review-team',1)").await.unwrap();
    let (source, reader) = Record::start().await;
    let service = service.with_group_sources(BTreeMap::from([("application".into(), reader)]));
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        authenticator: Arc::new(
            CaseworkAuthenticator::new(&project, vec![issuer_verifier("main", &idp, false)])
                .unwrap(),
        ),
        service,
        project: Arc::new(project),
    });
    let (client, server) = native_review_client(app.clone()).await;
    let token = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&token, "producer");
    let reviewer = human_token(&idp, "reviewer", "staff");
    let colleague = human_token(&idp, "colleague", "staff");
    let staff = || CaseworkAuth::new(&reviewer, "staff");
    let final_staff = || CaseworkAuth::new(&colleague, "staff");
    let explanation = client
        .formal_return_policy(auth(), "application")
        .await
        .unwrap()
        .value;
    assert!(work.request.policy.matches(&explanation.binding()));
    source.file(&mut work, 1, 0, "original");
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    if change == Change::Ordinary {
        // The current four-field filing descriptor alone cannot vouch for
        // the replacement relationship, even if the answer looks right.
        source.trusted_replacement.store(false, Ordering::SeqCst);
        assert!(post(&app, &idp, WORK, "missing-attestation", &json!(work))
            .await
            .status()
            .is_client_error());
        source.trusted_replacement.store(true, Ordering::SeqCst);
        // A register that refuses the sign-in of Casework says nothing about
        // this work. The producer sends it again under the same key.
        source.refusing.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            let waiting = post(&app, &idp, WORK, "initial", &json!(work)).await;
            assert_eq!(waiting.status(), StatusCode::SERVICE_UNAVAILABLE);
            let problem: Value =
                serde_json::from_slice(&to_bytes(waiting.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(problem["code"], "source.unavailable");
        }
        source.refusing.store(false, Ordering::SeqCst);
        let opened = db
            .query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap();
        assert_eq!(opened.get::<_, i64>(0), 0);
    }
    // Discard the response. Acceptance is recovered solely by the original key.
    assert_eq!(
        post(&app, &idp, WORK, "initial", &json!(work))
            .await
            .status(),
        StatusCode::CREATED
    );
    let initial = client
        .lookup_review_work_acceptance(auth(), "initial", &work, &digest)
        .await
        .unwrap()
        .value;
    let id = initial.accepted.request_id;
    if change == Change::Ordinary {
        let mut alias = work.clone();
        alias.work_id = Uuid::new_v4();
        assert_eq!(
            post(&app, &idp, WORK, "alias", &json!(alias))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        assert!(client
            .lookup_review_work_acceptance(auth(), "initial", &alias, &digest)
            .await
            .is_err());
    }
    let first = take(&client, &reviewer, id).await;
    assert_eq!(first.stage_id, "check");
    assert!(client
        .decide_review_task(
            staff(),
            first.task_id,
            first.revision,
            "early",
            &send_back()
        )
        .await
        .is_err());
    client
        .decide_review_task(
            staff(),
            first.task_id,
            first.revision,
            "approve",
            &approve(),
        )
        .await
        .unwrap();
    let mut last = take(&client, &colleague, id).await;
    assert_eq!(last.stage_id, "decide");
    if change == Change::Ordinary {
        let prompt = client
            .request_followup(
                final_staff(),
                &last,
                "ask",
                &FollowUpRequest {
                    question: "detail".parse().unwrap(),
                },
            )
            .await
            .unwrap()
            .value;
        let applicant = human_token(&idp, "initiator", "initiator");
        let other = human_token(&idp, "another", "initiator");
        let reply = FollowUpReply::Text {
            text: "Access confirmed".into(),
        };
        assert!(client
            .reply_followup(
                CaseworkAuth::new(&other, "initiator"),
                &prompt,
                "wrong",
                &reply
            )
            .await
            .is_err());
        client
            .reply_followup(
                CaseworkAuth::new(&applicant, "initiator"),
                &prompt,
                "reply",
                &reply,
            )
            .await
            .unwrap();
        assert!(matches!(
            client
                .review_result(auth(), &initial.accepted)
                .await
                .unwrap(),
            ReviewResultResponse::Pending { .. }
        ));
        last = client
            .review_task(final_staff(), last.task_id)
            .await
            .unwrap()
            .value;
        let mut private = send_back();
        let DecisionKind::ChangesRequested {
            result: Some(ref mut result),
            ..
        } = private.decision
        else {
            unreachable!()
        };
        result["corrections"][1]["evidence"] = json!("internal");
        assert!(client
            .decide_review_task(
                final_staff(),
                last.task_id,
                last.revision,
                "private",
                &private
            )
            .await
            .is_err());
        let mut stale = work.clone();
        source.file(&mut stale, 2, 1, "original");
        assert!(client
            .decide_review_task(
                final_staff(),
                last.task_id,
                last.revision,
                "stale",
                &send_back()
            )
            .await
            .is_err());
        source.file(&mut work, 1, 0, "original");
    }
    client
        .decide_review_task(
            final_staff(),
            last.task_id,
            last.revision,
            "return",
            &send_back(),
        )
        .await
        .unwrap();
    client
        .decide_review_task(
            final_staff(),
            last.task_id,
            last.revision,
            "return",
            &send_back(),
        )
        .await
        .unwrap();
    assert!(client
        .decide_review_task(
            final_staff(),
            last.task_id,
            last.revision,
            "duplicate",
            &send_back()
        )
        .await
        .is_err());
    let ReviewResultResponse::Available(result) = client
        .review_result(auth(), &initial.accepted)
        .await
        .unwrap()
    else {
        panic!("return missing")
    };
    let returned = result.value;
    assert_eq!(returned.status, ReviewResultStatus::ChangesRequested);
    assert_eq!(returned.result, Some(return_body()));
    assert_eq!(returned.public_reason, None);
    assert!(!json!(returned).to_string().contains("Internal"));
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM casework_review_requests WHERE lifecycle='reviewing'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        0
    );
    assert!(matches!(
        client
            .close_review_work(auth(), "registry", "initial", &work, &digest)
            .await
            .unwrap()
            .value,
        ReviewSubmissionClosure::AlreadyTerminal { .. }
    ));
    let mut next = work.clone();
    next.request.work = Some(ReviewWork {
        procedure: "service".into(),
        step: "corrected".into(),
        round: 2,
    });
    next.request.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"venue":"North Hall","day":"2027-06-02","category":"open"},
        "returnReview":{"version":1,"previous":{"requestId":id,"resultId":returned.result_id,"submissionDigest":digest,"subject":work.request.subject}}}),
    };
    let version = if change == Change::Gap { 4 } else { 2 };
    let hidden = if change == Change::Hidden {
        "updated"
    } else {
        "original"
    };
    if change == Change::Ordinary {
        source.file(&mut next, version, 0, hidden);
        assert!(post(&app, &idp, WORK, "unrelated", &json!(next))
            .await
            .status()
            .is_client_error());
    }
    if change == Change::Gap {
        let mut intervening = next.clone();
        source.file(&mut intervening, 2, 1, "different");
        source.file(&mut intervening, 3, 1, "original");
    }
    source.file(&mut next, version, 1, hidden);
    let next_digest = work_submission_digest("registry", "events", &next).unwrap();
    if change == Change::Ordinary {
        for (path, value) in [
            (
                "/request/context/snapshot/returnReview/previous",
                Value::Null,
            ),
            ("/request/subject/id", json!(Uuid::new_v4())),
            ("/workId", json!(Uuid::new_v4())),
            ("/request/work/round", json!(3)),
            ("/request/work/procedure", json!("different")),
            ("/request/requesterReference", json!("different")),
            ("/request/initiator/subject", json!("other")),
            ("/request/firstSubmittedAt", json!("2025-01-01T00:00:00Z")),
            ("/request/context/snapshot/display/day", json!("2027-06-03")),
            (
                "/request/context/snapshot/returnReview/previous/requestId",
                json!(Uuid::new_v4()),
            ),
            (
                "/request/context/snapshot/returnReview/previous/resultId",
                json!(Uuid::new_v4()),
            ),
            (
                "/request/context/snapshot/returnReview/previous/submissionDigest",
                json!(next_digest),
            ),
            (
                "/request/context/snapshot/returnReview/previous/subject/digest",
                json!(next_digest),
            ),
        ] {
            let mut bad = json!(next);
            *bad.pointer_mut(path).expect(path) = value;
            assert!(
                post(&app, &idp, WORK, "invalid", &bad)
                    .await
                    .status()
                    .is_client_error(),
                "{path}"
            );
        }
        assert!(matches!(
            client
                .close_review_work(auth(), "registry", "prevent", &next, &next_digest)
                .await
                .unwrap()
                .value,
            ReviewSubmissionClosure::Prevented { .. }
        ));
        assert!(post(&app, &idp, WORK, "prevent", &json!(next))
            .await
            .status()
            .is_client_error());
        assert_eq!(
            db.query_one("SELECT count(*) FROM casework_review_work_keys", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );
    }
    if change == Change::Revoked {
        db.execute(
            "DELETE FROM casework_memberships WHERE subject='reviewer'",
            &[],
        )
        .await
        .unwrap();
    }
    if change == Change::Erased {
        db.execute(
            "DELETE FROM casework_review_decisions WHERE request_id=$1 AND decision='approve'",
            &[&id],
        )
        .await
        .unwrap();
    }
    let body = json!(next);
    let (left, right) = tokio::join!(
        post(&app, &idp, WORK, "left", &body),
        post(&app, &idp, WORK, "right", &body)
    );
    let (key, loser) = if left.status() == StatusCode::CREATED {
        ("left", right.status())
    } else {
        assert_eq!(
            right.status(),
            StatusCode::CREATED,
            "{change:?} {:?}",
            left.status()
        );
        ("right", left.status())
    };
    assert_eq!(loser, StatusCode::CONFLICT);
    let second = client
        .lookup_review_work_acceptance(auth(), key, &next, &next_digest)
        .await
        .unwrap()
        .value;
    let replay = client
        .create_or_recover_review_work(auth(), key, &next, &next_digest)
        .await
        .unwrap()
        .value;
    assert_eq!(replay, second);
    if change == Change::Ordinary {
        let mut renamed = next.clone();
        renamed.request.work.as_mut().unwrap().step = "again".into();
        assert_eq!(
            post(&app, &idp, WORK, "another", &json!(renamed))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        let mut skipped = next.clone();
        skipped.request.work.as_mut().unwrap().round = 3;
        source.file(&mut skipped, 3, 1, "original");
        assert!(post(&app, &idp, WORK, "skip", &json!(skipped))
            .await
            .status()
            .is_client_error());
        assert_eq!(
            client
                .create_or_recover_review_work(auth(), key, &next, &next_digest)
                .await
                .unwrap()
                .value,
            second
        );
    }
    assert_eq!(
        db.query_one("SELECT count(*) FROM casework_review_successors", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    let query = "SELECT t.stage_index,t.queue_id,r.first_submitted_at,r.context,
        (SELECT count(*) FROM casework_review_carried_approvals c WHERE c.request_id=r.request_id)
        FROM casework_review_requests r JOIN casework_review_tasks t USING(request_id) WHERE r.request_id=$1";
    let row = db
        .query_one(query, &[&second.accepted.request_id])
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, i32>(0),
        i32::from(change == Change::Target),
        "{change:?}"
    );
    assert_eq!(row.get::<_, i64>(4), i64::from(change == Change::Target));
    assert_eq!(
        row.get::<_, String>(1),
        if change == Change::Capped {
            "escalation"
        } else {
            "review"
        }
    );
    assert_eq!(
        row.get::<_, Option<chrono::DateTime<Utc>>>(2),
        work.request.first_submitted_at
    );
    let context: Value = row.get(3);
    assert!(context.get("returnReview").is_none());
    if change == Change::Target || change == Change::Capped {
        if change == Change::Capped {
            let held = take(&client, &reviewer, second.accepted.request_id).await;
            client
                .decide_review_task(
                    staff(),
                    held.task_id,
                    held.revision,
                    "second-check",
                    &approve(),
                )
                .await
                .unwrap();
        }
        let held = take(&client, &colleague, second.accepted.request_id).await;
        if change == Change::Target {
            // Business fields and digest alone do not authenticate the
            // replacement pointer. A signature must re-read that control.
            source.file(&mut next, version, 0, hidden);
            assert!(client
                .decide_review_task(
                    final_staff(),
                    held.task_id,
                    held.revision,
                    "lost-pointer",
                    &approve()
                )
                .await
                .is_err());
            source.file(&mut next, version, 1, hidden);
            db.execute(
                "DELETE FROM casework_memberships WHERE subject='reviewer'",
                &[],
            )
            .await
            .unwrap();
            assert!(client
                .decide_review_task(
                    final_staff(),
                    held.task_id,
                    held.revision,
                    "lost-grant",
                    &approve()
                )
                .await
                .is_err());
            db.execute(
                "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
                VALUES ('review-team',$1,'reviewer','staff')",
                &[&idp.issuer()],
            )
            .await
            .unwrap();
        }
        if change == Change::Capped {
            assert!(client
                .decide_review_task(
                    final_staff(),
                    held.task_id,
                    held.revision,
                    "beyond-limit",
                    &send_back()
                )
                .await
                .is_err());
        }
        client
            .decide_review_task(
                final_staff(),
                held.task_id,
                held.revision,
                "complete",
                &approve(),
            )
            .await
            .unwrap();
    }
    assert!(matches!(
        client
            .close_review_work(auth(), "registry", "initial", &work, &digest)
            .await
            .unwrap()
            .value,
        ReviewSubmissionClosure::AlreadyTerminal { .. }
    ));
    server.abort();
}

#[tokio::test]
async fn formal_return_filing_successor_is_exclusive_after_two_corrections_and_reply_loss() {
    exercise(Change::Ordinary).await;
}

#[tokio::test]
async fn formal_return_resume_requires_continuity_and_eligible_retained_approvals() {
    for change in [
        Change::Target,
        Change::Hidden,
        Change::Gap,
        Change::Revoked,
        Change::Erased,
    ] {
        exercise(change).await;
    }
}

#[tokio::test]
async fn formal_return_escalation_is_an_owner_limit_and_never_an_automatic_decision() {
    exercise(Change::Capped).await;
}
