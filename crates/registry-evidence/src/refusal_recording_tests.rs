//! Every refusal the Evidence boundary answers with 401, 403 or 429 is counted
//! under the check that failed, logged once with that check, and answered with
//! the bytes it has always had.
//!
//! The golden file holds each answer's status, headers and body (minus the
//! per-request trace id). It was written from the tree before the check was
//! threaded through, so a pass proves no refusal answer changed.
//! `REGISTRY_EVIDENCE_WRITE_GOLDEN=1` rewrites it.

use super::*;
use registry_platform_authcommon::FailedCheck;

const GOLDEN: &str = "tests/golden/refusal_answers.json";
const TOKEN_CANARY: &str = "refusal-token-canary-value";
const CLIENT_CANARY: &str = "refusal-client-canary-value";
const SCOPE_CLAIM: &str = "scope";

/// What the request carries besides its route.
enum Credential {
    Absent,
    Header(&'static str),
    Repeated,
    Token(String),
}

struct Scenario {
    name: &'static str,
    method: &'static str,
    route: &'static str,
    credential: Credential,
    accept: Option<&'static str>,
    body: Option<EvidenceRequest>,
    status: StatusCode,
    check: FailedCheck,
}

fn evidence(
    name: &'static str,
    credential: Credential,
    body: EvidenceRequest,
    status: StatusCode,
    check: FailedCheck,
) -> Scenario {
    Scenario {
        name,
        method: "POST",
        route: "/v1/evidence",
        credential,
        accept: None,
        body: Some(body),
        status,
        check,
    }
}

fn claims_without(removed: &[&str], replaced: Value) -> Value {
    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": TOKEN_ISSUER,
        "aud": TOKEN_AUDIENCE,
        "sub": "requester-principal-canary",
        "iat": now - 1,
        "exp": now + 298,
        "client_id": "evidence-task-agent",
        "registry_actor_kind": "service",
        (SCOPE_CLAIM): "evidence:invoke",
        "evidence_tags": ["fixture-agency"],
        "evidence_audience": EVIDENCE_AUDIENCE
    });
    let object = claims.as_object_mut().expect("claims are an object");
    for name in removed {
        object.remove(*name);
    }
    object.extend(
        replaced
            .as_object()
            .expect("replacements are an object")
            .clone(),
    );
    claims
}

/// A well-formed token whose signature segment is not the signature of its
/// payload.
fn token_with_tampered_signature() -> String {
    let token = access_token(None);
    let (signing_input, _) = token.rsplit_once('.').expect("a compact token");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode([0u8; 64]))
}

/// A token whose header names a key the verifier does not hold.
fn token_with_unknown_key() -> String {
    let token = access_token(None);
    let mut segments = token.split('.');
    let _ = segments.next();
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({"alg": "ES256", "kid": "unknown-key", "typ": "at+jwt"}))
            .expect("header serializes"),
    );
    format!(
        "{header}.{}.{}",
        segments.next().expect("payload"),
        segments.next().expect("signature")
    )
}

fn scenarios() -> Vec<Scenario> {
    let now = Utc::now().timestamp();
    let adult = adult_request;
    let mut wrong_purpose = adult_request();
    wrong_purpose.purpose = "no-such-purpose".to_owned();
    let mut unknown_profile = adult_request();
    unknown_profile.subjects[0].selector.profile = "no-such-profile".to_owned();
    let mut pinned = adult_request();
    pinned.expected_configuration_revision = Some(format!("sha256:{}", "0".repeat(64)));
    let unauthorized = StatusCode::UNAUTHORIZED;
    let forbidden = StatusCode::FORBIDDEN;
    vec![
        evidence(
            "no-authorization-header",
            Credential::Absent,
            adult(),
            unauthorized,
            FailedCheck::CredentialMissing,
        ),
        evidence(
            "non-bearer-scheme",
            Credential::Header("Basic abc"),
            adult(),
            unauthorized,
            FailedCheck::CredentialMissing,
        ),
        evidence(
            "repeated-authorization-header",
            Credential::Repeated,
            adult(),
            unauthorized,
            FailedCheck::CredentialMalformed,
        ),
        evidence(
            "double-space-separator",
            Credential::Header("Bearer  abc"),
            adult(),
            unauthorized,
            FailedCheck::CredentialMalformed,
        ),
        evidence(
            "not-a-compact-token",
            Credential::Header("Bearer refusal-token-canary-value"),
            adult(),
            unauthorized,
            FailedCheck::CredentialMalformed,
        ),
        evidence(
            "wrong-issuer",
            Credential::Token(access_token_for_issuer(
                "https://other.invalid",
                "requester-principal-canary",
                None,
            )),
            adult(),
            unauthorized,
            FailedCheck::TokenIssuer,
        ),
        evidence(
            "expired-token",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"iat": now - 900, "exp": now - 600}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::TokenTime,
        ),
        evidence(
            "wrong-audience",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"aud": "https://other.invalid/audience"}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::TokenAudience,
        ),
        evidence(
            "unknown-key",
            Credential::Token(token_with_unknown_key()),
            adult(),
            unauthorized,
            FailedCheck::TokenKey,
        ),
        evidence(
            "tampered-signature",
            Credential::Token(token_with_tampered_signature()),
            adult(),
            unauthorized,
            FailedCheck::TokenSignature,
        ),
        evidence(
            "client-not-admitted",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"client_id": CLIENT_CANARY}),
            ))),
            adult(),
            forbidden,
            FailedCheck::TokenClient,
        ),
        evidence(
            "sender-constrained-token",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"cnf": {"jkt": "thumbprint"}}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::SenderConstraint,
        ),
        evidence(
            "unknown-actor-kind",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"registry_actor_kind": "not-a-kind"}),
            ))),
            adult(),
            forbidden,
            FailedCheck::ActorKind,
        ),
        evidence(
            "development-marked-token",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({registry_platform_oidc::POSTURE_CLAIM: "development"}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::TaskGrantClaims,
        ),
        evidence(
            "evidence-audience-claim-is-not-a-url",
            Credential::Token(signed_access_token(claims_without(
                &[],
                json!({"evidence_audience": "not a url"}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::TokenClaims,
        ),
        evidence(
            "requester-tags-claim-absent",
            Credential::Token(signed_access_token(claims_without(
                &["evidence_tags"],
                json!({}),
            ))),
            adult(),
            unauthorized,
            FailedCheck::TokenClaims,
        ),
        evidence(
            "expired-task-grant",
            Credential::Token(access_token(Some({
                let mut grant = parent_grant_claims();
                grant["registry_grant_exp"] = json!(now - 1);
                grant
            }))),
            adult(),
            forbidden,
            FailedCheck::TaskGrantExpired,
        ),
        Scenario {
            name: "batch-without-credential",
            method: "POST",
            route: "/v1/evidence/batch",
            credential: Credential::Absent,
            accept: None,
            body: None,
            status: unauthorized,
            check: FailedCheck::CredentialMissing,
        },
        Scenario {
            name: "discovery-without-credential",
            method: "GET",
            route: "/v1/evidence-definitions",
            credential: Credential::Absent,
            accept: None,
            body: None,
            status: unauthorized,
            check: FailedCheck::CredentialMissing,
        },
        Scenario {
            name: "discovery-with-wrong-issuer",
            method: "GET",
            route: "/v1/evidence-definitions",
            credential: Credential::Token(access_token_for_issuer(
                "https://other.invalid",
                "requester-principal-canary",
                None,
            )),
            accept: None,
            body: None,
            status: unauthorized,
            check: FailedCheck::TokenIssuer,
        },
        evidence(
            "no-entitlement-for-the-requester",
            Credential::Token(access_token(Some(
                json!({"evidence_tags": ["unmatched-agency"]}),
            ))),
            adult(),
            forbidden,
            FailedCheck::AccessProfile,
        ),
        evidence(
            "purpose-not-permitted",
            Credential::Token(access_token(None)),
            wrong_purpose,
            forbidden,
            FailedCheck::Purpose,
        ),
        evidence(
            "selector-profile-not-granted",
            Credential::Token(access_token(None)),
            unknown_profile,
            forbidden,
            FailedCheck::SubjectSelector,
        ),
        evidence(
            "revision-pin-mismatch",
            Credential::Token(access_token(None)),
            pinned,
            forbidden,
            FailedCheck::RevisionPin,
        ),
        Scenario {
            name: "response-format-not-permitted",
            method: "POST",
            route: "/v1/evidence",
            credential: Credential::Token(access_token(None)),
            accept: Some(EVIDENCE_SD_JWT_VC_MEDIA_TYPE),
            body: Some(adult_request()),
            status: forbidden,
            check: FailedCheck::Disclosure,
        },
    ]
}

fn build_request(scenario: &Scenario) -> HttpRequest<Body> {
    let mut builder = HttpRequest::builder()
        .method(scenario.method)
        .uri(scenario.route)
        .header("content-type", "application/json");
    match &scenario.credential {
        Credential::Absent => {}
        Credential::Header(value) => builder = builder.header("authorization", *value),
        Credential::Repeated => {
            builder = builder
                .header("authorization", "Bearer first.second.third")
                .header("authorization", "Bearer first.second.third");
        }
        Credential::Token(token) => {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
    }
    if let Some(accept) = scenario.accept {
        builder = builder.header("accept", accept);
    }
    let body = scenario.body.as_ref().map_or_else(Body::empty, |body| {
        Body::from(serde_json::to_vec(body).expect("the request serializes"))
    });
    builder.body(body).expect("the request builds")
}

/// The family line of `evidence_request_refusals_total` for one check, or zero
/// when the exposition carries no such series.
fn counted(exposition: &str, check: FailedCheck) -> u64 {
    let prefix = format!(
        "evidence_request_refusals_total{{check=\"{}\"}} ",
        check.as_str()
    );
    exposition
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map_or(0, |value| value.parse().expect("a counter value"))
}

struct Observed {
    answer: Value,
    exposition: String,
}

/// Serve one scenario on a fresh runtime, so its counter and log budget are its
/// own, and return what the caller received and what the registry then held.
async fn serve(scenario: &Scenario) -> Observed {
    let fixture = acceptance_runtime_with_posture_authenticator(
        registry_platform_config::Posture::Production,
    )
    .await;
    let (app, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    let response = app
        .oneshot(build_request(scenario))
        .await
        .expect("the router answers");
    let status = response.status();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().expect("ASCII header").to_owned())
    };
    let headers = json!({
        "content-type": header("content-type"),
        "www-authenticate": header("www-authenticate"),
        "retry-after": header("retry-after"),
        "cache-control": header("cache-control"),
        "vary": header("vary"),
    });
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body reads");
    let mut body: Value = serde_json::from_slice(&bytes).expect("a problem body");
    body.as_object_mut()
        .expect("a problem object")
        .insert("traceId".to_owned(), json!("<trace>"));
    Observed {
        answer: json!({"status": status.as_u16(), "headers": headers, "body": body}),
        exposition: metrics.render(),
    }
}

fn golden_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDEN)
}

#[tokio::test]
async fn the_evidence_router_serves_the_status_specific_problem_contract_in_both_postures() {
    use crate::contracts::assert_served_problem;
    use registry_platform_config::Posture;
    let post = "/v1/evidence";
    let definitions = "/v1/evidence-definitions";
    for posture in [Posture::Production, Posture::Development] {
        let visible = |check| (posture == Posture::Development).then_some(check);
        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        make_writable(&prepared.bundle_root);
        mutate_acceptance_configuration(&prepared.bundle_root.join("evidence.yaml"), |config| {
            config["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(1);
            config["rateLimits"]["burstPerPrincipal"] = json!(1);
        });
        refresh_package_envelope(&prepared.bundle_root);
        make_read_only(&prepared.bundle_root);
        let runtime = initialize_acceptance_with_posture(prepared, posture, false).await;
        let app = build_app(Arc::clone(&runtime.runtime));
        for (name, code) in [
            ("no-authorization-header", ProblemCode::AuthenticationFailed),
            ("client-not-admitted", ProblemCode::NotAuthorized),
        ] {
            let scenario = scenarios()
                .into_iter()
                .find(|case| case.name == name)
                .unwrap();
            let response = app.clone().oneshot(build_request(&scenario)).await.unwrap();
            assert_eq!(response.status(), code.status());
            let bytes = axum::body::to_bytes(response.into_body(), 16_384)
                .await
                .unwrap();
            let body = serde_json::from_slice(&bytes).unwrap();
            assert_served_problem(post, "post", &body, code, visible(scenario.check.as_str()));
        }

        Mock::given(method("POST"))
            .and(path("/v1/facts"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&runtime.server)
            .await;
        let http = TestServer::new(app);
        let bearer = format!("Bearer {}", access_token(None));
        let source = http
            .post(post)
            .add_header("authorization", &bearer)
            .json(&adult_request())
            .await;
        source.assert_status(StatusCode::SERVICE_UNAVAILABLE);
        assert_served_problem(
            post,
            "post",
            &source.json(),
            ProblemCode::DependencyUnavailable,
            None,
        );
        let limited = http
            .get(definitions)
            .add_header("authorization", &bearer)
            .await;
        limited.assert_status(StatusCode::TOO_MANY_REQUESTS);
        assert_served_problem(
            definitions,
            "get",
            &limited.json(),
            ProblemCode::RateLimited,
            visible("rate-limit"),
        );

        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        let runtime = initialize_acceptance_with_posture(prepared, posture, true).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime.runtime)));
        let issuer = http
            .get(definitions)
            .add_header("authorization", &bearer)
            .await;
        issuer.assert_status(StatusCode::SERVICE_UNAVAILABLE);
        assert_served_problem(
            definitions,
            "get",
            &issuer.json(),
            ProblemCode::ServiceUnavailable,
            visible("key-source-unavailable"),
        );
    }
}

#[test]
fn every_refusal_is_counted_logged_once_by_its_check_and_answered_as_before() {
    let scenarios = scenarios();
    let mut answers = serde_json::Map::new();
    let mut failures = Vec::new();
    for scenario in &scenarios {
        let slot: Arc<Mutex<Option<Observed>>> = Arc::new(Mutex::new(None));
        let sink = Arc::clone(&slot);
        let emitted = capture_evidence_logs(|| async {
            *sink.lock().expect("observation slot") = Some(serve(scenario).await);
        });
        let observed = slot
            .lock()
            .expect("observation slot")
            .take()
            .expect("the scenario ran");
        answers.insert(scenario.name.to_owned(), observed.answer.clone());

        if observed.answer["status"] != json!(scenario.status.as_u16()) {
            failures.push(format!(
                "{}: status {} where {} was expected",
                scenario.name, observed.answer["status"], scenario.status
            ));
            continue;
        }
        let count = counted(&observed.exposition, scenario.check);
        if count != 1 {
            failures.push(format!(
                "{}: the {} series counted {count}, expected 1",
                scenario.name,
                scenario.check.as_str()
            ));
        }
        for other in FailedCheck::ALL {
            if other != scenario.check && counted(&observed.exposition, other) != 0 {
                failures.push(format!(
                    "{}: {} was counted as well",
                    scenario.name,
                    other.as_str()
                ));
            }
        }
        let refused: Vec<&Value> = emitted
            .iter()
            .filter(|record| record["fields"]["decision"] == json!("refused"))
            .collect();
        if refused.len() != 1
            || refused[0]["fields"]["failed_check"] != json!(scenario.check.as_str())
        {
            failures.push(format!(
                "{}: expected one refused line for {}, saw {refused:?}",
                scenario.name,
                scenario.check.as_str()
            ));
        }
        if let Some(claim) = match scenario.check {
            FailedCheck::TokenAudience => Some("aud claim"),
            FailedCheck::TokenTime if scenario.name == "expired-token" => Some("exp claim"),
            _ => None,
        } {
            if !refused.first().is_some_and(|record| {
                record["fields"]["remedy"]
                    .as_str()
                    .is_some_and(|remedy| remedy.contains(claim))
            }) {
                failures.push(format!(
                    "{}: the operator diagnostic must name {claim}",
                    scenario.name
                ));
            }
        }
        let raw = serde_json::to_string(&emitted).expect("captured records serialize");
        for canary in [TOKEN_CANARY, CLIENT_CANARY, "requester-principal-canary"] {
            if raw.contains(canary) {
                failures.push(format!("{}: a log line carried {canary}", scenario.name));
            }
        }
    }

    let answers = Value::Object(answers);
    if std::env::var_os("REGISTRY_EVIDENCE_WRITE_GOLDEN").is_some() {
        let mut text = serde_json::to_string_pretty(&answers).expect("the golden serializes");
        text.push('\n');
        fs::write(golden_path(), text).expect("the golden is written");
    } else {
        let golden: Value = serde_json::from_str(
            &fs::read_to_string(golden_path()).expect("the golden file is readable"),
        )
        .expect("the golden parses");
        assert_eq!(answers, golden, "a refusal answer changed");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Evidence declares no delegation and checks no proof of possession, so its
/// configured issuers refuse a token carrying `act`, `may_act`, or `cnf`. The
/// caller receives the same answer as any other refused credential, the refusal
/// is counted and logged once under `delegation` or `sender-constraint`, and
/// the operator's line names the claim.
#[test]
fn a_delegated_token_is_refused_as_a_credential_and_counted_under_delegation() {
    let credential = |name: &'static str, claims: Value, check: FailedCheck| {
        evidence(
            name,
            Credential::Token(signed_access_token(claims_without(&[], claims))),
            adult_request(),
            StatusCode::UNAUTHORIZED,
            check,
        )
    };
    let (cnf_observed, cnf_emitted) = serve_capturing(&credential(
        "sender-constrained-token",
        json!({"cnf": {"jkt": "thumbprint"}}),
        FailedCheck::SenderConstraint,
    ));
    assert_eq!(
        counted(&cnf_observed.exposition, FailedCheck::SenderConstraint),
        1,
        "sender-constrained-token"
    );
    let cnf_refused: Vec<&Value> = cnf_emitted
        .iter()
        .filter(|record| record["fields"]["decision"] == json!("refused"))
        .collect();
    assert_eq!(
        cnf_refused.len(),
        1,
        "sender-constrained-token: {cnf_refused:?}"
    );
    assert_eq!(
        cnf_refused[0]["fields"]["failed_check"],
        json!(FailedCheck::SenderConstraint.as_str()),
        "sender-constrained-token"
    );
    let cnf_remedy = cnf_refused[0]["fields"]["remedy"]
        .as_str()
        .unwrap_or_default();
    assert!(
        cnf_remedy.contains("cnf"),
        "sender-constrained-token: {cnf_remedy}"
    );

    for scenario in [
        credential(
            "actor-token",
            json!({"act": {"sub": "assistant"}}),
            FailedCheck::Delegation,
        ),
        credential(
            "may-act-token",
            json!({"may_act": {"sub": "assistant"}}),
            FailedCheck::Delegation,
        ),
    ] {
        let (observed, emitted) = serve_capturing(&scenario);
        assert_eq!(observed.answer, cnf_observed.answer, "{}", scenario.name);
        assert_eq!(
            counted(&observed.exposition, FailedCheck::Delegation),
            1,
            "{}",
            scenario.name
        );
        let refused: Vec<&Value> = emitted
            .iter()
            .filter(|record| record["fields"]["decision"] == json!("refused"))
            .collect();
        assert_eq!(refused.len(), 1, "{}: {refused:?}", scenario.name);
        assert_eq!(
            refused[0]["fields"]["failed_check"],
            json!(FailedCheck::Delegation.as_str()),
            "{}",
            scenario.name
        );
        let remedy = refused[0]["fields"]["remedy"].as_str().unwrap_or_default();
        assert!(
            remedy.contains("act") && remedy.contains("may_act"),
            "{}: {remedy}",
            scenario.name
        );
    }
}

/// Serve one scenario as [`serve`] does, with the log records it emitted.
fn serve_capturing(scenario: &Scenario) -> (Observed, Vec<Value>) {
    let slot: Arc<Mutex<Option<Observed>>> = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&slot);
    let emitted = capture_evidence_logs(|| async {
        *sink.lock().expect("observation slot") = Some(serve(scenario).await);
    });
    let observed = slot
        .lock()
        .expect("observation slot")
        .take()
        .expect("the scenario ran");
    (observed, emitted)
}

/// A request over the per-principal budget is a `429` counted under
/// `rate-limit`, with its `Retry-After` unchanged.
#[tokio::test]
async fn a_request_over_the_rate_budget_is_counted_under_rate_limit() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        configuration["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(1);
        configuration["rateLimits"]["burstPerPrincipal"] = json!(1);
    });
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let runtime = Arc::new(
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .expect("rate-limited runtime initializes"),
    );
    let (app, metrics) = build_app_with_metrics(runtime);
    let http = TestServer::new(app);
    let token = access_token(None);

    http.get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {token}"))
        .await
        .assert_status_ok();
    assert_eq!(counted(&metrics.render(), FailedCheck::RateLimit), 0);
    let limited = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(limited.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), "1");
    assert_eq!(limited.header("content-type"), "application/problem+json");
    assert_eq!(limited.header("cache-control"), "no-store");
    let body: Value = limited.json();
    assert_eq!(body["status"], json!(429));
    assert_eq!(body["code"], json!("evidence.rate-limited"));
    assert_eq!(body["title"], json!("Evidence request rate is exhausted"));
    assert_eq!(
        body["detail"],
        json!("the Evidence request rate is exhausted")
    );
    assert_eq!(counted(&metrics.render(), FailedCheck::RateLimit), 1);
}

/// A scope refusal names the claim and the scopes the configuration declares.
/// Nothing the token carried reaches the line, whatever scopes it held.
#[test]
fn a_scope_refusal_logs_the_declared_values_and_none_of_the_tokens() {
    const SCOPE_CANARY: &str = "scope-canary-held-by-the-token";
    let scenario = evidence(
        "token-lacks-the-required-scope",
        Credential::Token(access_token(Some(json!({"scope": SCOPE_CANARY})))),
        adult_request(),
        StatusCode::FORBIDDEN,
        FailedCheck::Scope,
    );
    let answered: Arc<Mutex<Option<StatusCode>>> = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&answered);
    let emitted = capture_evidence_logs(|| async {
        let fixture = acceptance_runtime_with(
            authenticator()
                .with_scope_claim(SCOPE_CLAIM.to_owned())
                .with_required_scopes(vec!["evidence:invoke".to_owned()]),
        )
        .await;
        let (app, _metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
        let response = app
            .oneshot(build_request(&scenario))
            .await
            .expect("the router answers");
        *sink.lock().expect("status slot") = Some(response.status());
    });
    assert_eq!(
        answered.lock().expect("status slot").take(),
        Some(StatusCode::FORBIDDEN)
    );
    let refused: Vec<&Value> = emitted
        .iter()
        .filter(|record| record["fields"]["decision"] == json!("refused"))
        .collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    let fields = &refused[0]["fields"];
    assert_eq!(fields["failed_check"], json!("scope"));
    assert_eq!(fields["scope_claim"], json!("scope"));
    assert_eq!(fields["required_scope"], json!("evidence:invoke"));
    let raw = serde_json::to_string(&emitted).expect("captured records serialize");
    assert!(
        !raw.contains(SCOPE_CANARY),
        "a log line carried the token's scope"
    );
}

#[tokio::test]
async fn the_same_token_reaches_the_same_profile_in_both_postures() {
    use registry_platform_config::Posture;

    let authorization = format!("Bearer {}", access_token(None));
    let mut responses = Vec::new();
    let mut profiles = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let fixture = acceptance_runtime_with_posture_authenticator(posture).await;
        assert_eq!(fixture.runtime.posture().posture(), posture);
        let caller = fixture
            .runtime
            .authenticate_test_caller(&access_token(None))
            .await
            .unwrap();
        let selected =
            crate::selector::match_entitlement(fixture.runtime.bundle(), &adult_request(), &caller)
                .unwrap();
        profiles.push(selected.authority_profile().to_owned());
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
        let response = http
            .get("/v1/evidence-definitions")
            .add_header("authorization", authorization.clone())
            .await;
        response.assert_status_ok();
        let mut body = response.json::<Value>();
        let definitions = body["definitions"]
            .as_array_mut()
            .expect("admitted definitions");
        assert!(!definitions.is_empty());
        for definition in definitions {
            definition
                .as_object_mut()
                .expect("definition object")
                .remove("configurationRevision");
        }
        responses.push(body["definitions"].clone());
    }
    assert_eq!(responses[0], responses[1]);
    assert_eq!(profiles[0], profiles[1]);
}

#[test]
fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    let scenario = evidence(
        "jwt-typed-token",
        Credential::Token(signed_access_token_with_type(
            claims_without(&[], json!({})),
            "JWT",
        )),
        adult_request(),
        StatusCode::UNAUTHORIZED,
        FailedCheck::TokenType,
    );
    let emitted = capture_evidence_logs(|| async {
        let observed = serve(&scenario).await;
        assert_eq!(observed.answer["status"], json!(401));
        assert!(!observed.answer.to_string().contains("accessTokenType"));
    });
    let refusal = emitted
        .iter()
        .find(|record| record["fields"]["failed_check"] == json!("token-type"))
        .expect("a token type refusal was logged");
    assert!(refusal["fields"]["remedy"]
        .as_str()
        .is_some_and(|remedy| remedy.contains("accessTokenType")));
}

#[tokio::test]
async fn a_human_only_profile_refuses_an_unspecified_kind() {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    mutate_acceptance_configuration(
        &prepared.bundle_root.join("evidence.yaml"),
        |configuration| {
            for profile in configuration["authorityProfiles"]
                .as_object_mut()
                .unwrap()
                .values_mut()
            {
                profile["actorKind"] = json!("human");
            }
        },
    );
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    let key = PrivateJwk::parse(AUTH_PRIVATE_JWK).unwrap();
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [key.public()]})))
        .mount(&prepared.server)
        .await;
    let mut bundle = crate::bundle::Bundle::load(&prepared.bundle_root).unwrap();
    bundle.config.edit_primary_issuer(|issuer| {
        issuer.core.provider.jwks_source = registry_platform_config::JwksSource::Uri {
            uri: registry_platform_yaml::Url::new(format!(
                "{}/.well-known/jwks.json",
                prepared.server.uri(),
            ))
            .unwrap(),
        };
    });
    let configured =
        Authenticator::from_config(&bundle.config.authentication, Default::default()).unwrap();
    let fixture = initialize_acceptance(prepared, configured).await;
    let token = signed_access_token_with_type(
        claims_without(&["registry_actor_kind"], json!({})),
        "at+jwt",
    );
    let caller = fixture
        .runtime
        .authenticate_test_caller(&token)
        .await
        .unwrap();
    let entitlement =
        crate::selector::match_entitlement(fixture.runtime.bundle(), &adult_request(), &caller);
    assert!(matches!(
        entitlement,
        Err(crate::selector::AuthorizationError::Unauthorized(
            FailedCheck::ActorKind
        ))
    ));
    let response = TestServer::new(build_app(fixture.runtime))
        .post("/v1/evidence")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&adult_request())
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_grant_ceiling_listing_kinds_refuses_an_unspecified_caller() {
    let (_prepared, runtime) = activated_authority_fixture().await;
    let context = crate::auth::AuthenticatedContext::test_context(
        "requester",
        vec!["fixture-agency".to_owned()],
        EVIDENCE_AUDIENCE,
        Ok(None),
        Value::Null,
    )
    .with_test_actor_kind(None);
    let error = crate::selector::match_entitlement(runtime.bundle(), &adult_request(), &context);
    assert!(matches!(
        error,
        Err(crate::selector::AuthorizationError::Unauthorized(
            FailedCheck::ActorKind
        ))
    ));
}

#[tokio::test]
async fn an_unauthorized_caller_cannot_distinguish_a_hidden_requirement_in_development() {
    let (_prepared, runtime) = activated_authority_fixture().await;
    let mut nonexistent = adult_request();
    nonexistent.requirement = "urn:example:fixture:requirement:nonexistent:v1".to_owned();
    nonexistent.purpose = "probe-purpose".to_owned();

    let mut restricted = adult_request();
    restricted.purpose = "probe-purpose".to_owned();

    // Unmatched tags with unspecified actor kind (would hit grantCeiling.actorKinds
    // before profile lookup if ceilings ran first) and with a matching actor kind
    // (would hit requirement.purposes before profile lookup if purposes ran first).
    for actor_kind in [None, Some(registry_platform_oidc::ActorKind::Service)] {
        let context = crate::auth::AuthenticatedContext::test_context(
            "requester",
            vec!["unmatched-agency".to_owned()],
            EVIDENCE_AUDIENCE,
            Ok(None),
            Value::Null,
        )
        .with_test_actor_kind(actor_kind);
        let unknown_error =
            crate::selector::match_entitlement(runtime.bundle(), &nonexistent, &context)
                .expect_err("nonexistent requirement is refused");
        let restricted_error =
            crate::selector::match_entitlement(runtime.bundle(), &restricted, &context)
                .expect_err("restricted requirement is refused");
        assert_eq!(
            unknown_error,
            crate::selector::AuthorizationError::Unauthorized(FailedCheck::AccessProfile)
        );
        assert_eq!(
            restricted_error, unknown_error,
            "actor_kind={actor_kind:?} must not reveal hidden requirement ceiling or purposes"
        );
    }
}

#[tokio::test]
async fn admission_refusals_answer_403_while_anonymous_keeps_401() {
    let build_from_config = |actor_kind: Option<&'static str>| async move {
        let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
        let key = PrivateJwk::parse(AUTH_PRIVATE_JWK).unwrap();
        Mock::given(method("GET"))
            .and(path("/.well-known/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [key.public()]})))
            .mount(&prepared.server)
            .await;
        let mut bundle = crate::bundle::Bundle::load(&prepared.bundle_root).unwrap();
        bundle.config.edit_primary_issuer(|issuer| {
            issuer.core.provider.jwks_source = registry_platform_config::JwksSource::Uri {
                uri: registry_platform_yaml::Url::new(format!(
                    "{}/.well-known/jwks.json",
                    prepared.server.uri(),
                ))
                .unwrap(),
            };
            if let Some(kind) = actor_kind {
                issuer.core.actor_kind = Some(serde_json::from_value(json!(kind)).unwrap());
            }
        });
        let configured =
            Authenticator::from_config(&bundle.config.authentication, Default::default()).unwrap();
        let fixture = initialize_acceptance(prepared, configured).await;
        let http = TestServer::new(build_app(Arc::clone(&fixture.runtime)));
        (fixture, http)
    };

    let (_fixture, http) = build_from_config(None).await;

    // Identity-only token -> 403 evidence.denied without WWW-Authenticate.
    let identity_only =
        signed_access_token(claims_without(&[], json!({"scope": "openid profile"})));
    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {identity_only}"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert!(response.maybe_header("www-authenticate").is_none());
    let body: Value = response.json();
    assert_eq!(body["code"], json!("evidence.denied"));

    // Unlisted client -> 403 evidence.denied without WWW-Authenticate.
    let unlisted = signed_access_token(claims_without(&[], json!({"client_id": CLIENT_CANARY})));
    let response = http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {unlisted}"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert!(response.maybe_header("www-authenticate").is_none());
    let body: Value = response.json();
    assert_eq!(body["code"], json!("evidence.denied"));

    // Kind conflict against declared issuer kind -> 403 evidence.denied.
    let (_declared_fixture, declared_http) = build_from_config(Some("human")).await;
    let conflict = signed_access_token(claims_without(
        &[],
        json!({"registry_actor_kind": "service"}),
    ));
    let response = declared_http
        .get("/v1/evidence-definitions")
        .add_header("authorization", format!("Bearer {conflict}"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert!(response.maybe_header("www-authenticate").is_none());
    let body: Value = response.json();
    assert_eq!(body["code"], json!("evidence.denied"));

    // Anonymous request still answers 401 auth.invalid-credential with WWW-Authenticate.
    let response = http.get("/v1/evidence-definitions").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert!(response.maybe_header("www-authenticate").is_some());
    let body: Value = response.json();
    assert_eq!(body["code"], json!("auth.invalid-credential"));
}

#[test]
fn config_refused_key_sources_answer_503_service_unavailable() {
    use registry_platform_oidc::{OidcEndpoint, OidcError, StaticJwksError};
    for error in [
        OidcError::StaticKeySet(StaticJwksError::Empty),
        OidcError::ConflictingEndpointConfiguration,
        OidcError::InsecureHttpRequiresOptIn,
        OidcError::EndpointRefused {
            endpoint: OidcEndpoint::Issuer,
            remedy: "review the issuer endpoint",
        },
    ] {
        let check = error.failed_check();
        assert_eq!(check, FailedCheck::KeySourceUnavailable, "{error:?}");
        assert_eq!(
            crate::runtime::refusal_code_for_check(check).problem(),
            ProblemCode::ServiceUnavailable,
            "{error:?}"
        );
    }
}

#[test]
fn every_failed_check_maps_through_refusal_class() {
    use registry_platform_authcommon::RefusalClass;
    for check in FailedCheck::ALL {
        let problem = crate::runtime::refusal_code_for_check(check).problem();
        let expected = match check.class() {
            RefusalClass::Credential => ProblemCode::AuthenticationFailed,
            RefusalClass::Admission => ProblemCode::NotAuthorized,
            RefusalClass::Unavailable => {
                if check == FailedCheck::RateLimit {
                    ProblemCode::RateLimited
                } else {
                    ProblemCode::ServiceUnavailable
                }
            }
        };
        assert_eq!(problem, expected, "{check:?}");
    }
}
