// SPDX-License-Identifier: Apache-2.0
//! A review authority that refuses the sign-in of BReg says nothing about any
//! one application. The hand-offs wait, and each goes through once.
use super::*;

/// An authority whose sign-in check a test can close and open again, and
/// that can answer every call with one status.
#[derive(Default)]
pub(super) struct Office {
    refusing: AtomicBool,
    /// While set, every call gets this status without a usable body.
    pub(super) answering: Mutex<Option<StatusCode>>,
    attempts: Mutex<Vec<(String, ReviewCreateRequest)>>,
    pub(super) reviews: Mutex<BTreeMap<String, ReviewRequestAccepted>>,
    pub(super) cancelled: Mutex<Vec<Uuid>>,
    /// The result of each review that the office decided.
    pub(super) decided: Mutex<BTreeMap<Uuid, (Uuid, ReviewResultStatus)>>,
}

impl Office {
    fn refusal(&self) -> Option<Response> {
        if let Some(status) = *self.answering.lock().unwrap() {
            return Some(response(status, json!({"unusable":"answer"})));
        }
        self.refusing.load(Ordering::SeqCst).then(|| {
            (
                StatusCode::UNAUTHORIZED,
                [
                    ("content-type", "application/problem+json"),
                    ("traceparent", TRACE),
                ],
                json!({"type":"https://review-provider.example.test/problems/authentication",
                    "title":"Sign-in refused","status":401,"detail":"authority-detail-canary",
                    "code":"authentication.refused",
                    "traceId":"0123456789abcdef0123456789abcdef"})
                .to_string(),
            )
                .into_response()
        })
    }
}

async fn create(
    State(office): State<Arc<Office>>,
    headers: HeaderMap,
    Json(request): Json<ReviewCreateRequest>,
) -> Response {
    let key = headers["idempotency-key"].to_str().unwrap().to_owned();
    office
        .attempts
        .lock()
        .unwrap()
        .push((key.clone(), request.clone()));
    if let Some(refused) = office.refusal() {
        return refused;
    }
    let accepted = office
        .reviews
        .lock()
        .unwrap()
        .entry(key)
        .or_insert_with(|| ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: request.subject.clone(),
            policy: policy(),
            submission_digest: registry_review_client::submission_digest(
                PRODUCER,
                &request.subject.source,
                &request,
            )
            .unwrap(),
        })
        .clone();
    response(StatusCode::CREATED, json!(accepted))
}

async fn cancel(State(office): State<Arc<Office>>, AxumPath(id): AxumPath<Uuid>) -> Response {
    if let Some(refused) = office.refusal() {
        return refused;
    }
    if office.decided.lock().unwrap().contains_key(&id) {
        // A decided review is erased after its retention time.
        return (StatusCode::NOT_FOUND, [("traceparent", TRACE)]).into_response();
    }
    office.cancelled.lock().unwrap().push(id);
    let accepted = office
        .reviews
        .lock()
        .unwrap()
        .values()
        .find(|review| review.request_id == id)
        .cloned()
        .unwrap();
    response(
        StatusCode::OK,
        json!(ReviewCancelResponse::Cancelled {
            result: result(&accepted, Uuid::new_v4(), ReviewResultStatus::Cancelled),
        }),
    )
}

async fn empty_feed(State(office): State<Arc<Office>>) -> Response {
    office
        .refusal()
        .unwrap_or_else(|| response(StatusCode::OK, json!({"items":[]})))
}

async fn decision(State(office): State<Arc<Office>>, AxumPath(id): AxumPath<Uuid>) -> Response {
    if let Some(refused) = office.refusal() {
        return refused;
    }
    let Some((result_id, status)) = office.decided.lock().unwrap().get(&id).copied() else {
        return (StatusCode::ACCEPTED, [("traceparent", TRACE)]).into_response();
    };
    let accepted = office
        .reviews
        .lock()
        .unwrap()
        .values()
        .find(|review| review.request_id == id)
        .cloned()
        .unwrap();
    response(StatusCode::OK, json!(result(&accepted, result_id, status)))
}

pub(super) struct Run {
    /// Names the authority for the applicant's side and serves its token.
    applicant_side: Authority,
    pub(super) fixture: client_http::ClientFixture,
    pub(super) office: Arc<Office>,
    pub(super) registry: ReviewAuthorityRegistry,
    now: Arc<Mutex<tokio::time::Instant>>,
    server: tokio::task::JoinHandle<()>,
}

impl Run {
    pub(super) async fn start() -> Self {
        Self::start_serving(registry()).await
    }

    pub(super) async fn start_serving(registry: registry_breg::CompiledRegistry) -> Self {
        let applicant_side = Authority::start(false, true).await;
        let bindings = applicant_side.registry.clone();
        let fixture =
            client_http::ClientFixture::start_with_mutations(registry, claims(), move |service| {
                service.with_review_result_source(bindings)
            })
            .await;
        let office = Arc::new(Office::default());
        let app = Router::new()
            .route("/v1/review-requests", post(create))
            .route("/v1/review-requests/{id}/cancel", post(cancel))
            .route("/v1/review-requests/{id}/result", get(decision))
            .route("/v1/review-results", get(empty_feed))
            .route("/v1/review-asks", get(empty_feed))
            .with_state(office.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let now = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let registry = Self::registry_at(&endpoint, &applicant_side, &now);
        Self {
            applicant_side,
            fixture,
            office,
            registry,
            now,
            server,
        }
    }

    fn registry_at(
        endpoint: &str,
        applicant_side: &Authority,
        now: &Arc<Mutex<tokio::time::Instant>>,
    ) -> ReviewAuthorityRegistry {
        let client = ReviewAuthorityClient::new(
            AUTHORITY.into(),
            ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
                endpoint.parse().unwrap(),
            ))
            .unwrap(),
            Arc::new(Token(applicant_side.state.clone())),
            "producer".into(),
            PRODUCER.into(),
            7,
            None,
            None,
        )
        .unwrap();
        let clock = now.clone();
        ReviewAuthorityRegistry::new(BTreeMap::from([(AUTHORITY.into(), Arc::new(client))]))
            .unwrap()
            .with_feed_clock_for_test(Arc::new(move || *clock.lock().unwrap()))
    }

    /// Point the worker at an address where nothing listens, and get back
    /// the registry that reaches the office.
    pub(super) async fn disconnect(&mut self) -> ReviewAuthorityRegistry {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let nowhere = Self::registry_at(&endpoint, &self.applicant_side, &self.now);
        std::mem::replace(&mut self.registry, nowhere)
    }

    /// Let the worker do everything that is due now.
    pub(super) async fn work(&self) {
        for _ in 0..30 {
            let worked = run_review_authority_once_for_test(
                &self.fixture.pool,
                &self.registry,
                &self.fixture.mutations,
            )
            .await;
            if !matches!(worked, Ok(true)) {
                return;
            }
        }
        panic!("the worker never rests");
    }

    /// Let `seconds` pass for the worker and for every hand-off, then work.
    pub(super) async fn after(&self, seconds: u64) {
        *self.now.lock().unwrap() += Duration::from_secs(seconds);
        self.fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET next_attempt_at=next_attempt_at-($1::bigint*interval '1 second'),
                        next_result_poll_at=next_result_poll_at-($1::bigint*interval '1 second')",
                &[&i64::try_from(seconds).unwrap()],
            )
            .await
            .unwrap();
        self.work().await;
    }

    pub(super) async fn finish(self) {
        self.server.abort();
        self.fixture.finish().await;
    }
}

#[tokio::test]
async fn hand_offs_wait_while_the_authority_refuses_the_sign_in_and_each_gets_one_review() {
    let run = Run::start().await;
    let mut ids = Vec::new();
    for name in ["first", "second", "third"] {
        ids.push(submitted(&run.fixture, &format!("refused-sign-in-{name}")).await);
    }
    run.office.refusing.store(true, Ordering::SeqCst);
    let logs = CapturedDiagnosticLogs::default();
    async {
        run.work().await;
        for round in 1..=12 {
            for id in &ids {
                let status = review_status(&run.fixture, *id).await;
                assert_eq!(status["handoff"], json!({"state":"pending"}));
                let proposal = read_raw(&run.fixture, &format!("/v1/proposals/{id}")).await;
                assert_eq!(proposal["status"], "in-review");
                assert!(proposal.get("handoffRefusal").is_none());
                assert!(refused_request_events(&run.fixture, *id).await.is_empty());
            }
            // One request asks whether the sign-in works again. The others
            // wait with it, so they hold up neither the worker nor the log.
            assert_eq!(run.office.attempts.lock().unwrap().len(), round);
            run.after(5).await;
        }
    }
    .with_subscriber(logs.subscriber_with_max_level(tracing::Level::DEBUG))
    .await;

    // The first refusal and the one a minute later say why they wait.
    let output = logs.text();
    let warnings = output
        .lines()
        .filter(|line| line.contains("refuses the sign-in") && line.contains("\"level\":\"WARN\""))
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 2, "{output}");
    for warning in warnings {
        for cause in [
            format!("\"authority\":\"{AUTHORITY}\""),
            "\"status\":401".into(),
            "\"problem_code\":\"authentication.refused\"".into(),
            "remote-uncertain".into(),
        ] {
            assert!(warning.contains(&cause), "{cause}: {warning}");
        }
    }
    for canary in [
        OUTGOING_TOKEN,
        "authority-detail-canary",
        "refused-sign-in-first",
        "After",
    ] {
        assert!(!output.contains(canary), "{canary}");
    }
    for id in &ids {
        assert!(!output.contains(&id.to_string()));
    }

    // The sign-in works again. Nobody does anything.
    let refused = std::mem::take(&mut *run.office.attempts.lock().unwrap());
    run.office.refusing.store(false, Ordering::SeqCst);
    run.after(5).await;
    for id in &ids {
        let delivered = job(&run.fixture, *id).await;
        assert_eq!(delivered["state"], "accepted");
        assert!(delivered["error"].is_null());
        let status = review_status(&run.fixture, *id).await;
        assert_eq!(status["handoff"], json!({"state":"accepted"}));
    }
    let accepted = run.office.attempts.lock().unwrap().clone();
    assert_eq!(accepted.len(), 3);
    assert_eq!(
        accepted
            .iter()
            .map(|(_, request)| request.subject.id.clone())
            .collect::<BTreeSet<_>>(),
        ids.iter().map(Uuid::to_string).collect()
    );
    for (key, request) in &refused {
        assert!(
            accepted
                .iter()
                .any(|(sent, same)| sent == key && json!(same) == json!(request)),
            "the same submission, unchanged"
        );
    }
    assert_eq!(run.office.reviews.lock().unwrap().len(), 3);
    run.after(3600).await;
    assert_eq!(run.office.attempts.lock().unwrap().len(), 3);
    run.finish().await;
}

#[tokio::test]
async fn a_proposal_withdrawn_while_the_sign_in_is_refused_leaves_no_open_review() {
    let run = Run::start().await;
    run.office.refusing.store(true, Ordering::SeqCst);
    let proposal = submitted_proposal(&run.fixture, "withdrawn-sign-in").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    let kept = submitted(&run.fixture, "kept-sign-in").await;
    run.work().await;
    let client = &run.fixture.http.client;
    let withdraw = client
        .prepare_proposal(
            &proposal,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse("withdrawn-sign-in-cancel").unwrap(),
        )
        .unwrap();
    client.execute_proposal(&withdraw).await.unwrap();
    run.after(5).await;
    let status = review_status(&run.fixture, id).await;
    assert_eq!(status["handoff"], json!({"state":"withdrawn"}));

    run.office.refusing.store(false, Ordering::SeqCst);
    run.after(5).await;
    assert_eq!(job(&run.fixture, id).await["state"], "cancelled");
    assert_eq!(job(&run.fixture, kept).await["state"], "accepted");
    let withdrawn = run
        .office
        .reviews
        .lock()
        .unwrap()
        .values()
        .filter(|review| review.subject.id == id.to_string())
        .map(|review| review.request_id)
        .collect::<Vec<_>>();
    assert_eq!(withdrawn.len(), 1);
    assert_eq!(*run.office.cancelled.lock().unwrap(), withdrawn);
    run.finish().await;
}
