//! Synthetic provider boundary. Neither the caller nor the pack handles a decision.

use super::*;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use serde::Serialize;

const MAX_AGE: Duration = Duration::from_millis(250);

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Scope {
    participant: String,
    agreement: String,
    operation: String,
    requirement: String,
    purpose: String,
    audience: String,
}

fn approved() -> Scope {
    Scope {
        participant: "benefits-office".into(),
        agreement: "civil-register-eligibility".into(),
        operation: "POST /v1/evidence".into(),
        requirement: "urn:example:fixture:requirement:adult-status:v1".into(),
        purpose: "fixture-eligibility".into(),
        audience: EVIDENCE_AUDIENCE.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Point {
    Admission,
    Search,
    Fetch,
    Resend,
    Release,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    Allowed,
    Withdrawn,
    Unavailable,
    Invalid,
    Mismatch,
    Stale,
}

#[derive(Clone, Serialize)]
struct Decision {
    scope: Scope,
    point: Point,
    challenge: u128,
    issued: Duration,
    allow: bool,
}

impl Decision {
    fn signed(&self, owner: &PrivateJwk) -> (Self, Vec<u8>) {
        let signature = sign(&serde_json::to_vec(self).unwrap(), owner).unwrap();
        (self.clone(), signature)
    }
}

fn check(
    reply: Option<(Decision, Vec<u8>)>,
    owner: &PublicJwk,
    scope: &Scope,
    point: Point,
    challenge: u128,
    now: impl FnOnce() -> Duration,
) -> Outcome {
    let Some((d, signature)) = reply else {
        return Outcome::Unavailable;
    };
    if registry_platform_crypto::verify(&serde_json::to_vec(&d).unwrap(), &signature, owner)
        .is_err()
    {
        Outcome::Invalid
    } else if &d.scope != scope || d.point != point || d.challenge != challenge {
        Outcome::Mismatch
    } else if now().checked_sub(d.issued).is_none_or(|age| age > MAX_AGE) {
        Outcome::Stale
    } else if !d.allow {
        Outcome::Withdrawn
    } else {
        Outcome::Allowed
    }
}

#[test]
fn a_signed_allow_is_specific_to_one_call_and_checkpoint() {
    let owner = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).unwrap();
    let allow = Decision {
        scope: approved(),
        point: Point::Fetch,
        challenge: 7,
        issued: Duration::ZERO,
        allow: true,
    };
    let verify = |reply, scope, now| check(reply, &owner.public(), &scope, Point::Fetch, 7, || now);
    assert_eq!(
        verify(Some(allow.signed(&owner)), approved(), MAX_AGE),
        Outcome::Allowed
    );
    for wrong in [
        Scope {
            participant: "other".into(),
            ..approved()
        },
        Scope {
            agreement: "other".into(),
            ..approved()
        },
        Scope {
            operation: "other".into(),
            ..approved()
        },
        Scope {
            requirement: "other".into(),
            ..approved()
        },
        Scope {
            purpose: "other".into(),
            ..approved()
        },
        Scope {
            audience: "other".into(),
            ..approved()
        },
    ] {
        assert_eq!(
            verify(Some(allow.signed(&owner)), wrong, MAX_AGE),
            Outcome::Mismatch
        );
    }
    for replay in [
        Decision {
            point: Point::Search,
            ..allow.clone()
        },
        Decision {
            challenge: 6,
            ..allow.clone()
        },
    ] {
        assert_eq!(
            verify(Some(replay.signed(&owner)), approved(), MAX_AGE),
            Outcome::Mismatch
        );
    }
    let other = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).unwrap();
    assert_eq!(
        verify(Some(allow.signed(&other)), approved(), MAX_AGE),
        Outcome::Invalid
    );
    assert_eq!(
        verify(
            Some(allow.signed(&owner)),
            approved(),
            MAX_AGE + Duration::from_nanos(1)
        ),
        Outcome::Stale
    );
    assert_eq!(
        verify(
            Some(
                Decision {
                    issued: MAX_AGE,
                    ..allow
                }
                .signed(&owner)
            ),
            approved(),
            Duration::ZERO
        ),
        Outcome::Stale
    );
}

#[derive(serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
enum Scenario {
    Control,
    Withdrawn,
    BeforeSearch,
    BeforeFetch,
    BeforeResend,
    ResendControl,
    BeforeRelease,
    Stale,
    Unavailable,
    WrongAgreement,
    BadSignature,
    WrongParticipant,
    NoLocalGrant,
    AuditUnavailable,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    scenario: Scenario,
    checks: Vec<Point>,
    outcome: Outcome,
    source: Vec<Point>,
}

#[tokio::test]
async fn agreement_withdrawal_stops_the_next_read_or_delivery() {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../../products/evidence/examples/external-authorization/cases.json"
    ))
    .unwrap();
    assert_eq!(
        cases
            .iter()
            .map(|c| c.scenario)
            .collect::<BTreeSet<_>>()
            .len(),
        14
    );
    for case in cases {
        exercise(case).await;
    }
}

async fn exercise(case: Case) {
    use Scenario::*;
    let scenario = case.scenario;
    let token = access_token_for(
        if scenario == WrongParticipant {
            "other-office"
        } else {
            "benefits-office"
        },
        (scenario == NoLocalGrant).then(|| json!({"evidence_tags":["other"]})),
    );
    let caller = authenticator().authenticate(&token).await.unwrap();
    let request = adult_request();
    let scope = Scope {
        participant: caller.principal().to_owned(),
        agreement: approved().agreement,
        operation: "POST /v1/evidence".into(),
        requirement: request.requirement.clone(),
        purpose: request.purpose.clone(),
        audience: caller.evidence_audience().to_owned(),
    };
    let gateway = MockServer::start().await;
    let prepared = prepare_fixture_with_pack_variant(
        &uuid::Uuid::new_v4().simple().to_string(),
        &gateway.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::SearchThenFetchOAuth,
        |_| {},
    );
    let deployment = DeploymentInputs::load(
        &prepared.runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the OAuth search and fetch fixture loads");
    let runtime = Arc::new(
        EvidenceRuntime::initialize_from_with_authenticator(deployment, authenticator())
            .await
            .unwrap(),
    );
    if scenario == AuditUnavailable {
        fs::write(&prepared.audit_path, b"{}\n").unwrap();
    }
    let provider = Arc::new(Mutex::new(Provider::new(scenario, scope)));
    let source = Arc::clone(&provider);
    Mock::given(wiremock::matchers::any())
        .respond_with(move |request: &wiremock::Request| source.lock().unwrap().receive(request))
        .mount(&gateway)
        .await;

    let mut delivered = None;
    let http = TestServer::new(build_app(Arc::clone(&runtime)));
    let admitted = provider.lock().unwrap().dispatch(Point::Admission, |_| {
        http.post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
    });
    if let Some(call) = admitted {
        if scenario == BeforeSearch {
            provider.lock().unwrap().owner.withdrawn = Some(Instant::now());
        }
        let response = call.await;
        if response.status_code() == StatusCode::OK {
            if scenario == BeforeRelease {
                provider.lock().unwrap().owner.withdrawn = Some(Instant::now());
            }
            delivered = provider
                .lock()
                .unwrap()
                .dispatch(Point::Release, |_| response.as_bytes().clone());
        } else {
            let (status, problem) = match scenario {
                NoLocalGrant => (StatusCode::FORBIDDEN, "evidence.denied"),
                AuditUnavailable => (StatusCode::SERVICE_UNAVAILABLE, "service.unavailable"),
                _ => (StatusCode::SERVICE_UNAVAILABLE, "source.unavailable"),
            };
            assert_eq!(response.status_code(), status, "{scenario:?}");
            assert_eq!(response.json::<Value>()["code"], problem, "{scenario:?}");
        }
    }

    let provider = provider.lock().unwrap();
    let mut expected = case
        .checks
        .iter()
        .map(|point| (*point, Outcome::Allowed))
        .collect::<Vec<_>>();
    expected.last_mut().unwrap().1 = case.outcome;
    assert_eq!(provider.audit, expected, "{scenario:?}");
    assert_eq!(provider.source, case.source, "{scenario:?}");
    assert_eq!(
        provider.tokens,
        match scenario {
            Withdrawn | WrongParticipant | AuditUnavailable | NoLocalGrant => 0,
            BeforeResend | ResendControl => 2,
            _ => 1,
        },
        "{scenario:?}"
    );
    let native = fs::read_to_string(&prepared.audit_path).unwrap();
    let audit = audit_entries(&native)
        .filter(|entry| scenario != AuditUnavailable || entry != &json!({}))
        .map(|entry| json!([entry["record"]["phase"], entry["record"]["decision"]]))
        .collect::<Vec<_>>();
    let decisions = match scenario {
        Withdrawn | WrongParticipant | AuditUnavailable => json!([]),
        NoLocalGrant => json!([["denial", "not-authorized"]]),
        BeforeRelease | Control | ResendControl => json!([
            ["access-attempt", "authorized"],
            ["disclosure-release", "released"]
        ]),
        _ => json!([
            ["access-attempt", "authorized"],
            ["transient-failure", "dependency-failure"]
        ]),
    };
    assert_eq!(json!(audit), decisions, "{scenario:?}");
    eprintln!(
        "{scenario:?}: maximum age at check {:?}, check to local handoff {:?}",
        provider.maximum_age, provider.handoff_gaps
    );
    if matches!(scenario, Control | ResendControl) {
        let bytes = delivered.expect("signed delivery");
        let evidence = verify_flattened_jws(
            &bytes,
            runtime.jwks(),
            &verification_policy(&runtime, &request, &bytes),
        )
        .unwrap();
        assert_eq!(
            evidence.supported_values[0].value,
            PublicValue::Boolean(true)
        );
        assert_minimized_payload(&bytes);
    } else {
        assert!(delivered.is_none(), "{scenario:?}");
    }
    // Restore the sealed test bundle only after the runtime has shut down,
    // so TempDir can remove its read-only directories on Unix.
    drop(http);
    drop(runtime);
    make_writable(&prepared.bundle_root);
    prepared.temporary.close().expect("remove the fixture");
}

// One isolated provider instance and fixed route per transaction. The owner
// has the signing key. Only its verification key is pinned at the boundary.
struct Owner {
    key: PrivateJwk,
    withdrawn: Option<Instant>,
    epoch: Instant,
}

impl Owner {
    // Shared monotonic clock for the synthetic authority and provider. Leave
    // room for a genuine, correctly signed decision older than the limit.
    fn now(&self) -> Duration {
        self.epoch.elapsed() + Duration::from_secs(1)
    }

    fn decide(
        &self,
        point: Point,
        challenge: u128,
        scenario: Scenario,
    ) -> Option<(Decision, Vec<u8>)> {
        let mut decision = Decision {
            scope: approved(),
            point,
            challenge,
            issued: self.now(),
            allow: self.withdrawn.is_none(),
        };
        if point == Point::Fetch {
            match scenario {
                Scenario::Unavailable => return None,
                Scenario::Stale => decision.issued = Duration::ZERO,
                Scenario::WrongAgreement => decision.scope.agreement = "other".into(),
                _ => {}
            }
        }
        let mut reply = decision.signed(&self.key);
        if scenario == Scenario::BadSignature && point == Point::Fetch {
            reply.1[0] ^= 1;
        }
        Some(reply)
    }
}

struct Provider {
    scenario: Scenario,
    scope: Scope,
    owner: Owner,
    trusted: PublicJwk,
    audit: Vec<(Point, Outcome)>,
    source: Vec<Point>,
    tokens: usize,
    credential: String,
    maximum_age: Duration,
    handoff_gaps: Vec<(Point, Duration)>,
}

impl Provider {
    fn new(scenario: Scenario, scope: Scope) -> Self {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).unwrap();
        Self {
            scenario,
            scope,
            trusted: key.public(),
            owner: Owner {
                key,
                withdrawn: (scenario == Scenario::Withdrawn).then(Instant::now),
                epoch: Instant::now(),
            },
            audit: Vec::new(),
            source: Vec::new(),
            tokens: 0,
            credential: String::new(),
            maximum_age: Duration::ZERO,
            handoff_gaps: Vec::new(),
        }
    }

    fn dispatch<T>(&mut self, point: Point, action: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if point == Point::Admission {
            assert!(self.audit.is_empty());
        } else {
            assert_eq!(
                self.audit.first(),
                Some(&(Point::Admission, Outcome::Allowed))
            );
        }
        let challenge = uuid::Uuid::new_v4().as_u128();
        let reply = self.owner.decide(point, challenge, self.scenario);
        let issued = reply.as_ref().map(|(d, _)| d.issued);
        let mut checked = None;
        let outcome = check(reply, &self.trusted, &self.scope, point, challenge, || {
            checked = Some(Instant::now());
            let now = self.owner.now();
            self.maximum_age = self.maximum_age.max(now.saturating_sub(issued.unwrap()));
            now
        });
        self.audit.push((point, outcome));
        if let Some(withdrawn) = self.owner.withdrawn {
            eprintln!("{point:?}: withdrawal to refusal {:?}", withdrawn.elapsed());
        }
        if outcome != Outcome::Allowed {
            return None;
        }
        self.handoff_gaps.push((point, checked.unwrap().elapsed()));
        Some(action(self))
    }

    // The real pack calls this private gateway. A 401 from the simulated
    // register makes Adapter obtain a fresh credential and send again.
    fn receive(&mut self, request: &wiremock::Request) -> ResponseTemplate {
        let point = match (request.method.as_str(), request.url.path()) {
            ("POST", "/token") => {
                self.tokens += 1;
                self.credential = uuid::Uuid::new_v4().to_string();
                return ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": self.credential, "token_type": "Bearer", "expires_in": 300
                }));
            }
            ("POST", "/v1/search") if self.tokens == 2 => Point::Resend,
            ("POST", "/v1/search") => Point::Search,
            ("GET", "/v1/records/record-001") => Point::Fetch,
            _ => panic!("unexpected gateway request"),
        };
        assert!(request
            .headers
            .get("authorization")
            .is_some_and(|value| value == format!("Bearer {}", self.credential).as_str()));
        self.dispatch(point, |source| source.read_register(point))
            .unwrap_or_else(|| ResponseTemplate::new(503))
    }

    fn read_register(&mut self, point: Point) -> ResponseTemplate {
        self.source.push(point);
        match point {
            Point::Search
                if matches!(
                    self.scenario,
                    Scenario::BeforeResend | Scenario::ResendControl
                ) =>
            {
                if self.scenario == Scenario::BeforeResend {
                    self.owner.withdrawn = Some(Instant::now());
                }
                ResponseTemplate::new(401)
            }
            Point::Search | Point::Resend => {
                if self.scenario == Scenario::BeforeFetch {
                    self.owner.withdrawn = Some(Instant::now());
                }
                ResponseTemplate::new(200)
                    .set_body_json(json!({"total":1, "record_id":"record-001"}))
            }
            Point::Fetch => {
                ResponseTemplate::new(200).set_body_json(json!({"date_of_birth":"2000-01-01"}))
            }
            _ => unreachable!(),
        }
    }
}
