//! Exercise the private channel and the public wallet as separate callers.
use super::*;
use registry_evidence_client::{
    operations::{Kind, Mode, Outcome, Receipt, Request},
    EvidenceClient, EvidenceClientConfig, PeerPolicy, StaticToken,
};
use registry_evidence_oid4vci::{
    authorizer::MintResourceServer,
    operations::{Capability, Grant, INTERACTIONS_PATH},
};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig, TokenVerifier, TokenVerifierConfig};
use std::sync::atomic::AtomicI64;
use store_support::{postgres, Keys};

// Fingerprints of the JSON strings "test-v1" and "test-v2" in the installed profiles.
const PIN: &str = "sha256:dae23e878b89723c0beb5d5903133eea8cfbe0545da54d47324002006a0c19c1";
const NEXT: &str = "sha256:2c287c30422412ca3a60d3d9d6ee5d0119469b9c54a176fc6e15f8dd47ff3c31";

fn request(kind: Kind, key: &str) -> Request {
    let mut request: Request = serde_json::from_str(include_str!(
        "../../../../products/evidence/fixtures/private-operations/presentation.json"
    ))
    .unwrap();
    request.key = key.to_owned();
    request.kind = kind;
    if kind == Kind::Status {
        request.credential_ref = Some("asset-1".to_owned());
    }
    request
}

fn principal(who: &str) -> AuthorizedOffer {
    AuthorizedOffer {
        client: Some(who.into()),
        subject: Some(format!("subject-{who}")),
    }
}

fn bearer(keys: &FixtureIssuer, who: &str) -> String {
    let now = Utc::now().timestamp();
    signed_jwt(
        &keys.signing_key,
        json!({"alg": "ES256", "typ":"at+jwt",
        "kid":keys.signing_public["kid"]}),
        json!({"iss": SUPPORT_ORIGIN,
        "sub":principal(who).subject,"client_id":who,"scope":"evidence:operate",
        "aud":ADOPTER_ORIGIN,"iat":now,"exp":now+300}),
    )
}

fn operation_auth(keys: &FixtureIssuer) -> MintResourceServer {
    let fetcher = JwksFetcher::new_static(
        serde_json::from_value(json!({"keys":[keys.signing_public]})).unwrap(),
        JwksFetcherConfig::defaults(),
    );
    MintResourceServer::new(Arc::new(TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            SUPPORT_ORIGIN,
            vec![ADOPTER_ORIGIN.into()],
            vec![jsonwebtoken::Algorithm::ES256],
            registry_platform_oidc::access_token_typ_set("at+jwt"),
        )
        .with_allowed_clients(vec!["portal".into(), "operator".into(), "other".into()])
        .with_max_token_lifetime(Some(Duration::from_secs(900))),
        Arc::new(fetcher),
    )))
    .with_required_scopes(vec!["evidence:operate".into()])
}

struct Owner {
    generation: &'static str,
    elapsed: Arc<AtomicI64>,
    issuer: Arc<FixtureIssuer>,
    auth: FixtureIssuer,
    holder: FixtureKey,
    schema: String,
}

impl Owner {
    fn new() -> Self {
        Self {
            generation: "test-v1",
            elapsed: Arc::default(),
            issuer: Arc::new(FixtureIssuer::new(definitions())),
            auth: FixtureIssuer::new(definitions()),
            holder: FixtureKey::generate(),
            schema: postgres::isolated_schema_name(),
        }
    }

    async fn start(&self) -> TestServer {
        self.start_with(Vec::new(), 0).await
    }

    async fn start_with(&self, extra: Vec<Grant>, offset: i64) -> TestServer {
        self.install(extra, offset, Keys::default(), store_support::bounds())
            .await
    }

    async fn install(
        &self,
        extra: Vec<Grant>,
        offset: i64,
        keys: Keys,
        bounds: registry_evidence_oid4vci::config::StoreConfig,
    ) -> TestServer {
        let directory = canonical_tempdir();
        let store = postgres::unmigrated(
            postgres::pool(),
            &self.schema,
            &bounds,
            keys,
            Duration::from_secs(15),
        );
        store.migrate().await.unwrap();
        let grants = [
            Capability::Offer {
                configuration: CONFIGURATION_ID.into(),
                subjects: serde_json::from_value(offer_body()["subjects"].clone()).unwrap(),
            },
            Capability::Presentation {
                policy: Box::new(relying_policy(&self.holder)),
                keys: self.issuer.trusted_jwks(),
            },
        ]
        .into_iter()
        .map(|capability| {
            Grant::new(
                &request(capability.kind(), "template"),
                principal("operator"),
                Some(principal("portal")),
                capability,
                Utc::now().timestamp() + 600,
                240,
                180,
            )
            .unwrap()
        })
        .chain(extra)
        .collect();
        let elapsed = self.elapsed.clone();
        let service = DeliveryService::with_halves(
            write_config(directory.path()),
            Arc::new(FixtureAuthorizer),
            self.issuer.clone(),
            Arc::new(
                DeliveryAudit::with_writer(
                    AuditWriter::from_line_sink(
                        Box::new(io::sink()),
                        registry_platform_config::Posture::Development,
                    ),
                    b"0123456789abcdef0123456789abcdef".to_vec(),
                )
                .unwrap(),
            ),
        )
        .with_clock(move || Utc::now().timestamp() + offset + elapsed.load(Ordering::SeqCst))
        .with_operations(
            Arc::new(store),
            store_support::generation(self.generation),
            operation_auth(&self.auth),
            grants,
        )
        .unwrap();
        TestServer::builder()
            .http_transport()
            .build(build_app(Arc::new(service)))
    }

    fn client(&self, server: &TestServer, who: &str) -> EvidenceClient {
        EvidenceClient::new(EvidenceClientConfig::new(
            server.server_url("/").unwrap(),
            Arc::new(StaticToken::new(bearer(&self.auth, who)).unwrap()),
            self.issuer.trusted_jwks(),
            vec![],
            PeerPolicy::AcceptDevelopmentPeer,
        ))
        .unwrap()
    }

    async fn interact(&self, server: &TestServer, handle: &str, action: Value) -> Value {
        let response = self.attempt(server, handle, action).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        response.json()
    }

    async fn attempt(
        &self,
        server: &TestServer,
        handle: &str,
        action: Value,
    ) -> axum_test::TestResponse {
        server
            .post(INTERACTIONS_PATH)
            .add_header(
                "authorization",
                format!("Bearer {}", bearer(&self.auth, "portal")),
            )
            .json(&json!({"handle":handle,"action":action}))
            .await
    }
}

async fn send(client: &EvidenceClient, mode: Mode, request: &Request) -> Receipt {
    let receipt = client
        .operation(mode, request, PIN)
        .await
        .expect("owner reachable")
        .expect("durable receipt");
    assert_eq!(receipt.generation, PIN);
    receipt
}

#[tokio::test]
async fn private_operations_require_the_installed_generation_even_for_absence() {
    use registry_evidence_client::{nonce::RequestNonce, operations::PATH};
    let owner = Owner::new();
    let server = owner.start().await;
    let req = request(Kind::Offer, "absent");
    for mode in [Mode::Observe, Mode::Create, Mode::Prevent] {
        for pin in [None, Some(NEXT)] {
            let nonce = RequestNonce::generate().unwrap();
            let mut command = json!({"request":req,"mode":mode,"nonce":nonce.as_str()});
            if let Some(pin) = pin {
                command["expectedGeneration"] = json!(pin);
            }
            let response = server
                .post(PATH)
                .add_header(
                    "authorization",
                    format!("Bearer {}", bearer(&owner.auth, "operator")),
                )
                .json(&command)
                .await;
            assert_eq!(
                response.status_code(),
                if pin.is_some() {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                }
            );
            let body = response.text();
            for value in [
                PIN,
                NEXT,
                nonce.as_str(),
                &req.subject_ref,
                "receipt",
                "handle",
            ] {
                assert!(!body.contains(value));
            }
        }
    }
    assert_eq!(postgres::count(&owner.schema, "operations").await, 0);
    assert_eq!(postgres::count(&owner.schema, "offer_ledgers").await, 0);
    assert_eq!(
        postgres::count(&owner.schema, "operation_namespace").await,
        0
    );
}

#[tokio::test]
async fn changing_generation_after_preflight_holds_the_original_operation() {
    let mut owner = Owner::new();
    let original = owner.start().await;
    let first = owner.client(&original, "operator");
    let outstanding = request(Kind::Offer, "open");
    let unsent = request(Kind::Offer, "not-sent");
    let opened = send(&first, Mode::Create, &outstanding).await;
    assert_eq!(opened.outcome, Outcome::Offered);
    assert!(first
        .operation(Mode::Observe, &unsent, PIN)
        .await
        .unwrap()
        .is_none());
    owner.generation = "test-v2";
    let replacement = owner.start().await;
    let changed = owner.client(&replacement, "operator");
    for req in [&unsent, &outstanding] {
        for mode in [Mode::Create, Mode::Observe, Mode::Prevent] {
            assert!(changed.operation(mode, req, PIN).await.is_err());
        }
    }
    // Even the replacement's own pin cannot authenticate the stored scope.
    for mode in [Mode::Create, Mode::Observe, Mode::Prevent] {
        assert!(changed.operation(mode, &outstanding, NEXT).await.is_err());
    }
    assert_eq!(postgres::count(&owner.schema, "operations").await, 1);
    assert_eq!(postgres::count(&owner.schema, "offer_ledgers").await, 1);
    assert_eq!(send(&first, Mode::Observe, &outstanding).await, opened);
    assert_eq!(send(&first, Mode::Create, &outstanding).await, opened);
    assert_eq!(postgres::count(&owner.schema, "offer_ledgers").await, 1);
    let separate = request(Kind::Presentation, "new-filing");
    assert!(changed
        .operation(Mode::Create, &separate, PIN)
        .await
        .is_err());
    let pending = changed
        .operation(Mode::Create, &separate, NEXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.generation, NEXT);
    assert_eq!(pending.outcome, Outcome::Pending);
    assert_eq!(
        changed
            .operation(Mode::Observe, &separate, NEXT)
            .await
            .unwrap(),
        Some(pending)
    );
    // Once the original grant expires, even its correct pin authorizes no
    // lookup or prevention. Keep the outstanding offer for its owner.
    owner.elapsed.store(601, Ordering::SeqCst);
    for mode in [Mode::Create, Mode::Observe, Mode::Prevent] {
        assert!(first.operation(mode, &outstanding, PIN).await.is_err());
    }
    assert_eq!(postgres::count(&owner.schema, "operations").await, 2);
    assert_eq!(postgres::count(&owner.schema, "offer_ledgers").await, 1);
}

#[tokio::test]
async fn withdrawal_serializes_with_creation_and_binds_the_original_request() {
    let owner = Owner::new();
    let first = owner.start().await;
    let second = owner.start().await;
    let a = owner.client(&first, "operator");
    let b = owner.client(&second, "operator");
    for (kind, key) in [(Kind::Presentation, "p"), (Kind::Offer, "o")] {
        let req = request(kind, key);
        assert!(a
            .operation(Mode::Observe, &req, PIN)
            .await
            .unwrap()
            .is_none());
        let prevented = send(&a, Mode::Prevent, &req).await;
        assert_eq!(prevented.outcome, Outcome::Prevented);
        assert_eq!(send(&b, Mode::Create, &req).await, prevented);
        let req = request(kind, &format!("race-{key}"));
        let (created, withdrawn) =
            tokio::join!(send(&a, Mode::Create, &req), send(&b, Mode::Prevent, &req));
        assert_eq!(created, withdrawn);
        if kind == Kind::Offer {
            assert!(matches!(
                created.outcome,
                Outcome::Offered | Outcome::Prevented
            ));
            assert_eq!(
                postgres::count(&owner.schema, "offer_ledgers").await,
                i64::from(created.outcome == Outcome::Offered)
            );
        } else {
            assert!(matches!(
                created.outcome,
                Outcome::Pending | Outcome::Prevented
            ));
        }
        assert_eq!(send(&b, Mode::Create, &req).await, created);
        assert_eq!(send(&a, Mode::Observe, &req).await, created);
        let mut wrong = req.clone();
        for field in 0..6 {
            match field {
                0 => wrong.audience.push('x'),
                1 => wrong.subject_ref.push('x'),
                2 => wrong.filing_ref.push('x'),
                3 => wrong.issuer.push('x'),
                4 => wrong.revision.push('x'),
                _ => wrong.purpose.push('x'),
            }
            assert!(a.operation(Mode::Observe, &wrong, PIN).await.is_err());
            wrong = req.clone();
        }
        assert!(owner
            .client(&second, "other")
            .operation(Mode::Create, &req, PIN)
            .await
            .is_err());
    }
    assert_eq!(postgres::count(&owner.schema, "operations").await, 4);
    assert!(postgres::count(&owner.schema, "offer_ledgers").await <= 1);
    assert_eq!(owner.issuer.call_count(), 0);
}

#[tokio::test]
async fn lost_replies_recover_one_offer_one_issuance_and_one_consumed_presentation() {
    let owner = Owner::new();
    let first = owner.start().await;
    let a = owner.client(&first, "operator");
    let offer = request(Kind::Offer, "first");
    let presentation = request(Kind::Presentation, "second");
    let original = send(&a, Mode::Create, &offer).await;
    assert_eq!(original.outcome, Outcome::Offered);
    assert!(a
        .operation(Mode::Create, &request(Kind::Presentation, "first"), PIN)
        .await
        .is_err());
    assert_eq!(owner.issuer.call_count(), 0);
    drop(first);
    let server = owner.start().await;
    let b = owner.client(&server, "operator");
    let recovered = send(&b, Mode::Create, &offer).await;
    assert_eq!(original, recovered);
    assert_eq!(postgres::count(&owner.schema, "offer_ledgers").await, 1);
    let wallet = owner
        .interact(&server, &recovered.handle, json!({"type":"resume"}))
        .await;
    let code = offered_code(&wallet);
    let refused = server
        .post(INTERACTIONS_PATH)
        .add_header(
            "authorization",
            format!("Bearer {}", bearer(&owner.auth, "operator")),
        )
        .json(&json!({"handle":recovered.handle,"action":{"type":"resume"}}))
        .await;
    assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);
    let token = server.post(TOKEN_PATH).form(&token_form(&code)).await;
    assert_eq!(token.status_code(), StatusCode::OK);
    let token = token.json::<Value>()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        owner
            .attempt(&server, &recovered.handle, json!({"type":"resume"}))
            .await
            .status_code(),
        StatusCode::CONFLICT
    );
    let challenge = nonce(&server, NONCE_PATH).await;
    let proof = inline_jwk_proof(
        &owner.holder,
        owner.holder.public.clone(),
        "ES256",
        &challenge,
        Utc::now().timestamp(),
    );
    let issued = credential_request(&server, CREDENTIAL_PATH, &token, vec![proof.clone()]).await;
    assert_eq!(issued.status_code(), StatusCode::OK);
    drop(issued);
    assert_ne!(
        credential_request(&server, CREDENTIAL_PATH, &token, vec![proof])
            .await
            .status_code(),
        StatusCode::OK
    );
    assert_eq!(owner.issuer.call_count(), 1);
    assert_eq!(
        send(&b, Mode::Observe, &offer).await.outcome,
        Outcome::Issued
    );

    let pending = send(&b, Mode::Create, &presentation).await;
    assert_eq!(pending.outcome, Outcome::Pending);
    let secret = owner
        .interact(&server, &pending.handle, json!({"type":"resume"}))
        .await;
    let challenge = secret["nonce"].as_str().unwrap();
    let again = owner
        .interact(&server, &pending.handle, json!({"type":"resume"}))
        .await;
    assert!(again == secret);
    let mut credentials = owner.issuer.issued_credentials();
    let credential = credentials.pop().unwrap();
    let kb = signed_jwt(
        &owner.holder.private,
        json!({"typ":"kb+jwt","alg":"ES256"}),
        json!({"nonce":challenge,"aud":PRESENTATION_AUDIENCE,"iat":Utc::now().timestamp(),
        "sd_hash":URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(&credential))}),
    );
    let present = json!({"type":"present","presentation":format!("{credential}{kb}")});
    let replica = owner.start().await;
    let (left, right) = tokio::join!(
        owner.attempt(&server, &pending.handle, present.clone()),
        owner.attempt(&replica, &pending.handle, present.clone())
    );
    let mut answers = [left.status_code(), right.status_code()];
    answers.sort();
    assert_eq!(answers, [StatusCode::OK, StatusCode::CONFLICT]);
    drop((left, right, replica));
    drop(server);
    let last = owner.start().await;
    let c = owner.client(&last, "operator");
    let complete = send(&c, Mode::Observe, &presentation).await;
    assert_eq!(complete.handle, pending.handle);
    assert_eq!(complete.outcome, Outcome::VerifiedTrue);
    assert!(complete.usable_until.unwrap() <= complete.verified_at.unwrap() + 180);
    assert_eq!(send(&c, Mode::Create, &presentation).await, complete);
    assert_eq!(
        send(&c, Mode::Observe, &offer).await.outcome,
        Outcome::Issued
    );
    let reused = last
        .post(INTERACTIONS_PATH)
        .add_header(
            "authorization",
            format!("Bearer {}", bearer(&owner.auth, "portal")),
        )
        .json(&json!({"handle":pending.handle,"action":present}))
        .await;
    assert_eq!(reused.status_code(), StatusCode::CONFLICT);
    let other = send(&c, Mode::Create, &request(Kind::Presentation, "third")).await;
    let _ = owner.interact(&last, &other.handle, present).await;
    assert_eq!(
        send(&c, Mode::Observe, &request(Kind::Presentation, "third"))
            .await
            .outcome,
        Outcome::NotEstablished
    );
    assert_eq!(postgres::count(&owner.schema, "operations").await, 3);
    let rows = postgres::admin()
        .await
        .query(
            &format!(
                "SELECT row_to_json(o)::text FROM {}.operations o",
                owner.schema
            ),
            &[],
        )
        .await
        .unwrap();
    for row in rows {
        let record: String = row.get(0);
        for private in [
            challenge,
            code.as_str(),
            token.as_str(),
            credential.as_str(),
            offer.subject_ref.as_str(),
            offer.filing_ref.as_str(),
            "synthetic-fixture-value",
            "subject-portal",
        ] {
            assert!(!record.contains(private));
            assert!(!format!("{pending:?}{offer:?}").contains(private));
        }
    }
}

#[tokio::test]
async fn status_uses_a_pinned_private_credential_and_the_current_signed_list() {
    use registry_evidence_client::operations::{
        Limits, PrivateCredential, StatusLists, StatusSnapshot,
    };
    use registry_evidence_verifier::{
        status_list::encode,
        verifier::{EvidenceVerificationPolicyDocument, VerificationPolicyApiVersion},
    };
    let owner = Owner::new();
    let keys = &owner.issuer;
    let holder = &owner.holder;
    let now = Utc::now();
    let nonce = registry_evidence_client::nonce::RequestNonce::generate()
        .unwrap()
        .as_str()
        .to_owned();
    let mut evidence = holder_bound_evidence(0, &holder.holder_public_key());
    evidence.subject_binding = SubjectBindingMode::AudienceScoped;
    evidence.audience = Some(PRESENTATION_AUDIENCE.into());
    evidence.request_nonce = Some(nonce.clone());
    let list_uri = "https://provider.example.org/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";
    let signer = SdJwtIssuer::from_jwk(PrivateJwk::parse(&keys.signing_key).unwrap()).unwrap();
    let mut input = issuance_input(&evidence, None, &BTreeMap::new()).unwrap();
    input.status = Some(json!({"status_list":{"uri":list_uri,"idx":1}}));
    let signed = signer.issue(input).await.unwrap().jwt;
    let document = EvidenceVerificationPolicyDocument {
        api_version: VerificationPolicyApiVersion::V2,
        kind: Default::default(),
        expected_assurance_profile: AssuranceProfile::Local,
        issued_by: evidence.issued_by,
        provided_by: evidence.provided_by,
        requirement: CONFIGURATION_ID.into(),
        evidence_type: EVIDENCE_TYPE.into(),
        purpose: PURPOSE.into(),
        audience: PRESENTATION_AUDIENCE.into(),
        configuration_revision: CONFIGURATION_REVISION.into(),
        request_nonce: nonce,
        expected_subjects: vec![ExpectedSubjectDocument {
            role: "primary".into(),
            binding: evidence.subjects[0].binding.clone(),
        }],
        expected_outputs: vec![ExpectedOutputDocument {
            handle: "result".into(),
            concept: CONCEPT.into(),
            required: true,
            form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
        }],
        revoked_key_ids: vec![],
        accepted_channels: vec![ChannelKind::Source],
        maximum_credential_age_seconds: None,
        maximum_assertion_lifetime_seconds: 3600,
        clock_skew_seconds: 0,
        credential_status: None,
    };
    let (writer, reader) = tokio::sync::watch::channel(None);
    let status = PrivateCredential::new(
        signed.as_bytes().to_vec(),
        document.clone(),
        keys.trusted_jwks(),
        StatusLists::Require(reader),
    )
    .unwrap();
    let limits = Limits {
        freshness_seconds: 120,
        maximum_age_seconds: 180,
    };
    assert_eq!(
        status.observe(now, limits).unwrap().outcome,
        Outcome::Unavailable
    );
    let status_request = request(Kind::Status, "initial");
    let grant = Grant::new(
        &status_request,
        principal("operator"),
        None,
        Capability::Status(Box::new(status)),
        now.timestamp() + 600,
        120,
        180,
    )
    .unwrap();
    let server = owner.start_with(vec![grant], 0).await;
    let client = owner.client(&server, "operator");
    assert!(client
        .operation(Mode::Create, &status_request, NEXT)
        .await
        .is_err());
    assert_eq!(postgres::count(&owner.schema, "operations").await, 0);
    let wait = request(Kind::Presentation, "pending-during-status-change");
    let pending = send(&client, Mode::Create, &wait).await;
    assert_eq!(pending.outcome, Outcome::Pending);
    let mut current = None;
    for (bits, state) in [
        (0, Outcome::Current),
        (2, Outcome::Suspended),
        (1, Outcome::Revoked),
        (3, Outcome::Revoked),
    ] {
        let jwt = signed_jwt(
            &keys.signing_key,
            json!({"alg":"ES256","typ":"statuslist+jwt","kid":keys.signing_public["kid"]}),
            json!({"sub":list_uri,"iat":now.timestamp(),"exp":now.timestamp()+85,"ttl":60,
                "status_list":{"bits":2,"lst":URL_SAFE_NO_PAD.encode(encode(2,&[0,bits,0,0]).unwrap())}}),
        );
        if bits == 0 {
            writer.send_replace(Some(Arc::new(StatusSnapshot {
                fetched_at: now - chrono::Duration::seconds(61),
                token: jwt.as_bytes().to_vec(),
            })));
            let expired = send(
                &client,
                Mode::Create,
                &request(Kind::Status, "expired-cache"),
            )
            .await;
            assert_eq!(expired.outcome, Outcome::Unavailable);
        }
        writer.send_replace(Some(Arc::new(StatusSnapshot {
            fetched_at: now,
            token: jwt.into_bytes(),
        })));
        let op = request(Kind::Status, &format!("read-{bits}"));
        let answer = send(&client, Mode::Create, &op).await;
        assert_eq!(answer.outcome, state);
        assert_eq!(answer.usable_until, Some(now.timestamp() + 60));
        assert!(answer.usable_at(answer.verified_at.unwrap()));
        assert!(!answer.usable_at(answer.usable_until.unwrap()));
        if bits == 0 {
            current = Some(answer);
        }
    }
    assert_eq!(
        current.unwrap(),
        send(&client, Mode::Observe, &request(Kind::Status, "read-0")).await
    );
    assert_eq!(pending, send(&client, Mode::Observe, &wait).await);
    let mut wrong_ref = status_request.clone();
    wrong_ref.credential_ref = Some("wallet-original".into());
    assert!(client
        .operation(Mode::Create, &wrong_ref, PIN)
        .await
        .is_err());
    writer.send_replace(Some(Arc::new(StatusSnapshot {
        fetched_at: now,
        token: b"unverifiable".to_vec(),
    })));
    assert_eq!(
        send(&client, Mode::Create, &status_request).await.outcome,
        Outcome::Unavailable
    );
    let skipped = PrivateCredential::new(
        signed.as_bytes().to_vec(),
        document.clone(),
        keys.trusted_jwks(),
        StatusLists::NotChecked,
    )
    .unwrap();
    assert_eq!(
        skipped.observe(now, limits).unwrap().outcome,
        Outcome::NotChecked
    );
    let mut wrong = document;
    wrong.expected_subjects[0].binding.push('z');
    let wrong = PrivateCredential::new(
        signed.into_bytes(),
        wrong,
        keys.trusted_jwks(),
        StatusLists::NotChecked,
    )
    .unwrap();
    assert!(wrong.observe(now, limits).is_err());
}

#[tokio::test]
async fn the_owner_distinguishes_decline_abandonment_and_unverified_receipt() {
    let owner = Owner::new();
    let server = owner.start().await;
    let client = owner.client(&server, "operator");
    for kind in [Kind::Presentation, Kind::Offer] {
        for (event, outcome) in [
            ("decline", Outcome::Declined),
            ("abandon", Outcome::Abandoned),
        ] {
            let req = request(kind, &format!("{kind:?}-{event}"));
            let initial = send(&client, Mode::Create, &req).await;
            let details = owner
                .interact(&server, &initial.handle, json!({"type":"resume"}))
                .await;
            owner
                .interact(&server, &initial.handle, json!({"type":event}))
                .await;
            if kind == Kind::Offer {
                assert_ne!(
                    server
                        .post(TOKEN_PATH)
                        .form(&token_form(&offered_code(&details)))
                        .await
                        .status_code(),
                    StatusCode::OK
                );
            }
            let terminal = send(&client, Mode::Observe, &req).await;
            assert_eq!(terminal.outcome, outcome);
            assert!(terminal.verified_at.is_none() && terminal.usable_until.is_none());
            assert_eq!(send(&client, Mode::Prevent, &req).await, terminal);
        }
    }
    assert_eq!(owner.issuer.call_count(), 0);
}

#[tokio::test]
async fn the_default_service_registers_no_private_channels() {
    let (_directory, _issuer, server) = deployment(definitions());
    for path in [
        INTERACTIONS_PATH,
        registry_evidence_client::operations::PATH,
    ] {
        let response = server.post(path).json(&json!({})).await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn expiration_is_decided_by_the_owner_and_failed_proofs_never_issue() {
    let owner = Owner::new();
    let first = owner.start().await;
    let client = owner.client(&first, "operator");
    let bad = request(Kind::Offer, "bad-proof");
    let handle = send(&client, Mode::Create, &bad).await.handle;
    let offer = owner
        .interact(&first, &handle, json!({"type":"resume"}))
        .await;
    let token = first
        .post(TOKEN_PATH)
        .form(&token_form(&offered_code(&offer)))
        .await
        .json::<Value>();
    let token = token["access_token"].as_str().unwrap();
    let refusal =
        credential_request(&first, CREDENTIAL_PATH, token, vec!["malformed".into()]).await;
    assert_ne!(refusal.status_code(), StatusCode::OK);
    let result = send(&client, Mode::Observe, &bad).await;
    assert_eq!(result.outcome, Outcome::Failed);
    assert!(!result.usable_at(Utc::now().timestamp()));
    let late = owner.start_with(vec![], store_support::LIFETIME + 1).await;
    let later = owner.client(&late, "operator");
    for kind in [Kind::Presentation, Kind::Offer] {
        let req = request(kind, &format!("expiry-{kind:?}"));
        let old = send(&client, Mode::Create, &req).await;
        assert_eq!(send(&client, Mode::Prevent, &req).await, old);
        assert_eq!(
            send(&later, Mode::Observe, &req).await.outcome,
            Outcome::Expired
        );
        assert_eq!(
            send(&client, Mode::Create, &req).await.outcome,
            Outcome::Expired
        );
        assert_eq!(
            owner
                .attempt(&first, &old.handle, json!({"type":"resume"}))
                .await
                .status_code(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(owner.issuer.call_count(), 0);
}

#[tokio::test]
async fn losing_the_issuer_confirmation_never_permits_a_second_issuance() {
    let owner = Owner::new();
    let server = owner.start().await;
    let client = owner.client(&server, "operator");
    let operation = request(Kind::Offer, "uncertain");
    let offer = send(&client, Mode::Create, &operation).await;
    let details = owner
        .interact(&server, &offer.handle, json!({"type":"resume"}))
        .await;
    let token = server
        .post(TOKEN_PATH)
        .form(&token_form(&offered_code(&details)))
        .await
        .json::<Value>();
    let token = token["access_token"].as_str().unwrap();
    let challenge = nonce(&server, NONCE_PATH).await;
    let proof = inline_jwk_proof(
        &owner.holder,
        owner.holder.public.clone(),
        "ES256",
        &challenge,
        Utc::now().timestamp(),
    );
    // Refuse the confirmation write after the issuer answers. A rollback of
    // this write cannot reopen the preceding committed one-shot token claim.
    let refuse = format!(
        "ALTER TABLE {}.operations ADD CONSTRAINT refuse_confirmation CHECK (outcome <> 'issued')",
        owner.schema,
    );
    postgres::admin()
        .await
        .batch_execute(&refuse)
        .await
        .unwrap();
    let first = credential_request(&server, CREDENTIAL_PATH, token, vec![proof.clone()]).await;
    assert_ne!(first.status_code(), StatusCode::OK);
    let received = send(&client, Mode::Observe, &operation).await;
    assert_eq!(received.outcome, Outcome::Received);
    assert!(!received.usable_at(Utc::now().timestamp()));
    assert_eq!(send(&client, Mode::Prevent, &operation).await, received);
    let second = credential_request(&server, CREDENTIAL_PATH, token, vec![proof]).await;
    assert_ne!(second.status_code(), StatusCode::OK);
    assert_eq!(owner.issuer.call_count(), 1);
}

#[tokio::test]
async fn a_valid_holder_signature_alone_does_not_establish_the_requested_finding() {
    let owner = Owner::new();
    let server = owner.start().await;
    let client = owner.client(&server, "operator");
    let other = FixtureKey::generate();
    for case in ["holder", "issuer", "audience", "old-proof", "bare"] {
        let request = request(Kind::Presentation, case);
        let receipt = send(&client, Mode::Create, &request).await;
        let detail = owner
            .interact(&server, &receipt.handle, json!({"type":"resume"}))
            .await;
        let holder = if case == "holder" {
            &other
        } else {
            &owner.holder
        };
        let signer = if case == "issuer" {
            &owner.auth
        } else {
            owner.issuer.as_ref()
        };
        let credential = signer
            .credentials_for(&[holder.holder_public_key()])
            .await
            .pop()
            .unwrap();
        let aud = if case == "audience" {
            "urn:example:different"
        } else {
            PRESENTATION_AUDIENCE
        };
        let now = Utc::now().timestamp();
        let iat = if case == "old-proof" { now - 600 } else { now };
        let kb = signed_jwt(
            &holder.private,
            json!({"typ":"kb+jwt","alg":"ES256"}),
            json!({"nonce":detail["nonce"],"aud":aud,"iat":iat,
            "sd_hash":URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(&credential))}),
        );
        let body = if case == "bare" {
            credential
        } else {
            format!("{credential}{kb}")
        };
        owner
            .interact(
                &server,
                &receipt.handle,
                json!({"type":"present","presentation":body}),
            )
            .await;
        let result = send(&client, Mode::Observe, &request).await;
        assert_eq!(result.outcome, Outcome::NotEstablished);
        assert!(!result.usable_at(now));
    }
}

#[test]
fn private_commands_require_a_generation_outside_the_business_request() {
    use registry_evidence_client::{nonce::RequestNonce, operations::Command};
    let request = request(Kind::Presentation, "private-operation");
    for mode in [Mode::Create, Mode::Observe, Mode::Prevent] {
        let nonce = RequestNonce::generate().unwrap();
        let mut command = json!({"mode":mode,"request":request,"nonce":nonce.as_str()});
        assert!(serde_json::from_value::<Command>(command.clone()).is_err());
        command["expectedGeneration"] = json!(PIN);
        let decoded: Command = serde_json::from_value(command.clone()).unwrap();
        assert_eq!(decoded.request, request);
        assert_eq!(json!(decoded), command);
    }
}

#[test]
fn the_private_wire_rejects_missing_absence_and_unsolicited_evidence() {
    use registry_evidence_client::operations::Reply;
    assert!(serde_json::from_value::<Reply>(json!({"nonce":"n","generation":PIN})).is_err());
    assert!(serde_json::from_value::<Reply>(json!({"nonce":"n","receipt":null})).is_err());
    assert!(
        serde_json::from_value::<Reply>(json!({"nonce":"n","generation":PIN,"receipt":null}))
            .unwrap()
            .receipt
            .is_none()
    );
    let mut op = serde_json::to_value(request(Kind::Offer, "opaque")).unwrap();
    op["proof"] = json!({"verified":true});
    assert!(serde_json::from_value::<Request>(op).is_err());
    let mut invalid = request(Kind::Presentation, "opaque");
    invalid.revision = "latest".to_owned();
    assert!(!invalid.valid());
    invalid = request(Kind::Status, "opaque");
    invalid.credential_ref = None;
    assert!(!invalid.valid());
}

/// Count reads at the signed upstream boundary. The client suite independently
/// runs both Boolean answers against the real Evidence source deployment.
#[tokio::test]
async fn the_check_receipt_is_recovered_without_a_second_signed_read() {
    use registry_evidence_client::{
        EvidenceRequestSpec, EvidenceResponseFormat, SelectorValue, SubjectExpectations,
        SubjectRequest,
    };
    use registry_evidence_verifier::{EVIDENCE_JWS_CTY, EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_JWS_TYP};
    let owner = Owner::new();
    let mut assertion = holder_bound_evidence(0, &owner.holder.holder_public_key());
    assertion.subject_binding = SubjectBindingMode::AudienceScoped;
    assertion.audience = Some(PRESENTATION_AUDIENCE.into());
    assertion.supported_values[0].value = PublicValue::Boolean(false);
    let question = EvidenceRequestSpec {
        response_format: EvidenceResponseFormat::SignedJws,
        requirement: CONFIGURATION_ID.into(),
        purpose: PURPOSE.into(),
        audience: PRESENTATION_AUDIENCE.into(),
        evidence_type: EVIDENCE_TYPE.into(),
        issued_by: assertion.issued_by.clone(),
        provided_by: assertion.provided_by.clone(),
        expected_assurance_profile: AssuranceProfile::Local,
        configuration_revision: CONFIGURATION_REVISION.into(),
        subjects: vec![SubjectRequest {
            role: "primary".into(),
            selector_profile: "record-lookup-v1".into(),
            selector_values: Some(vec![(
                "record_reference".into(),
                SelectorValue::from("synthetic-fixture-value"),
            )]),
        }],
        holder_keys: Vec::new(),
        expected_outputs: vec![ExpectedOutputDocument {
            handle: "outcome".into(),
            concept: CONCEPT.into(),
            required: true,
            form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
        }],
        maximum_assertion_lifetime_seconds: 3600,
        clock_skew_seconds: 0,
        subject_expectations: SubjectExpectations::Pinned(vec![ExpectedSubjectDocument {
            role: "primary".into(),
            binding: assertion.subjects[0].binding.clone(),
        }]),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let keys = owner.issuer.clone();
    let reply = move |Json(body): Json<Value>| {
        let keys = keys.clone();
        let mut assertion = assertion.clone();
        observed.fetch_add(1, Ordering::SeqCst);
        async move {
            assertion.request_nonce = Some(body["requestNonce"].as_str().unwrap().into());
            let jwt = signed_jwt(
                &keys.signing_key,
                json!({
                    "alg":"ES256", "kid":keys.signing_public["kid"],
                    "typ":EVIDENCE_JWS_TYP, "cty":EVIDENCE_JWS_CTY,
                }),
                serde_json::to_value(assertion).unwrap(),
            );
            let parts = jwt.split('.').collect::<Vec<_>>();
            let headers = [
                ("content-type", EVIDENCE_JWS_MEDIA_TYPE),
                (
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                ),
            ];
            let payload = json!({"protected":parts[0], "payload":parts[1], "signature":parts[2]});
            (headers, payload.to_string())
        }
    };
    let source = TestServer::builder()
        .http_transport()
        .build(Router::new().route("/v1/evidence", post(reply)));
    let reader = EvidenceClient::new(EvidenceClientConfig::new(
        source.server_url("/").unwrap(),
        Arc::new(StaticToken::new("synthetic-reader").unwrap()),
        owner.issuer.trusted_jwks(),
        vec![],
        PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let request = request(Kind::Check, "one-signed-read");
    let grant = || {
        Grant::new(
            &request,
            principal("operator"),
            None,
            Capability::Check {
                client: Arc::new(reader.with_trace_context(None)),
                question: Box::new(question.clone()),
            },
            Utc::now().timestamp() + 600,
            120,
            180,
        )
        .unwrap()
    };
    let instance = owner.start_with(vec![grant()], 0).await;
    let client = owner.client(&instance, "operator");
    assert!(client
        .operation(Mode::Create, &request, NEXT)
        .await
        .is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(postgres::count(&owner.schema, "operations").await, 0);
    let result = send(&client, Mode::Create, &request).await;
    assert_eq!(result.outcome, Outcome::VerifiedFalse);
    drop((source, instance));
    let restarted = owner.start_with(vec![grant()], 0).await;
    let retry = owner.client(&restarted, "operator");
    assert_eq!(send(&retry, Mode::Create, &request).await, result);
    assert_eq!(send(&retry, Mode::Observe, &request).await, result);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn saturated_or_rekeyed_owners_cannot_reopen_an_exchange() {
    let owner = Owner::new();
    let mut bounds = store_support::bounds();
    bounds.maximum_offers = 1;
    let first = owner.install(vec![], 0, Keys::default(), bounds).await;
    let client = owner.client(&first, "operator");
    let pending = request(Kind::Presentation, "pending");
    let record = send(&client, Mode::Create, &pending).await;
    let other = request(Kind::Presentation, "second");
    assert!(client.operation(Mode::Create, &other, PIN).await.is_err());
    assert_eq!(
        send(&client, Mode::Prevent, &other).await.outcome,
        Outcome::Prevented
    );
    let rotated = owner
        .install(
            vec![],
            0,
            Keys::tagged(store_support::Ring::of(store_support::TAG_TWO)),
            store_support::bounds(),
        )
        .await;
    let rotated = owner.client(&rotated, "operator");
    assert!(rotated
        .operation(Mode::Create, &pending, PIN)
        .await
        .is_err());
    assert_eq!(send(&client, Mode::Observe, &pending).await, record);
    assert_eq!(postgres::count(&owner.schema, "operations").await, 2);
}
