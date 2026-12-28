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
use store_support::{postgres, Keys};

fn request(kind: Kind, key: &str) -> Request {
    Request {
        key: key.to_owned(),
        kind,
        subject_ref: "synthetic-private-reference".to_owned(),
        filing_ref: "synthetic-filing-reference".to_owned(),
        purpose: PURPOSE.to_owned(),
        audience: PRESENTATION_AUDIENCE.to_owned(),
        issuer: "https://provider.example.org".to_owned(),
        requirement: CONFIGURATION_ID.to_owned(),
        revision: CONFIGURATION_REVISION.to_owned(),
        credential_ref: None,
    }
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
    issuer: Arc<FixtureIssuer>,
    auth: FixtureIssuer,
    holder: FixtureKey,
    schema: String,
}

impl Owner {
    fn new() -> Self {
        Self {
            issuer: Arc::new(FixtureIssuer::new(definitions())),
            auth: FixtureIssuer::new(definitions()),
            holder: FixtureKey::generate(),
            schema: postgres::isolated_schema_name(),
        }
    }

    async fn start(&self) -> TestServer {
        let directory = canonical_tempdir();
        let store = postgres::unmigrated(
            postgres::pool(),
            &self.schema,
            &store_support::bounds(),
            Keys::default(),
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
        .collect();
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
        .with_operations(
            Arc::new(store),
            store_support::generation("test-v1"),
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
            Arc::new(StaticToken::new(&bearer(&self.auth, who)).unwrap()),
            self.issuer.trusted_jwks(),
            vec![],
            PeerPolicy::AcceptDevelopmentPeer,
        ))
        .unwrap()
    }

    async fn interact(&self, server: &TestServer, handle: &str, action: Value) -> Value {
        let response = server
            .post(INTERACTIONS_PATH)
            .add_header(
                "authorization",
                format!("Bearer {}", bearer(&self.auth, "portal")),
            )
            .json(&json!({"handle":handle,"action":action}))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);
        response.json()
    }
}

async fn send(client: &EvidenceClient, mode: Mode, request: &Request) -> Receipt {
    client
        .operation(mode, request)
        .await
        .expect("owner reachable")
        .expect("durable receipt")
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
        assert!(a.operation(Mode::Observe, &req).await.unwrap().is_none());
        let prevented = send(&a, Mode::Prevent, &req).await;
        assert_eq!(prevented.outcome, Outcome::Prevented);
        assert_eq!(send(&b, Mode::Create, &req).await, prevented);
        let req = request(kind, &format!("race-{key}"));
        let (created, withdrawn) =
            tokio::join!(send(&a, Mode::Create, &req), send(&b, Mode::Prevent, &req));
        assert_eq!(created, withdrawn);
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
            assert!(a.operation(Mode::Observe, &wrong).await.is_err());
            wrong = req.clone();
        }
        assert!(owner
            .client(&second, "other")
            .operation(Mode::Create, &req)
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
        .operation(Mode::Create, &request(Kind::Presentation, "first"))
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
    let _lost = owner
        .interact(&server, &pending.handle, present.clone())
        .await;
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
    use registry_evidence_client::operations::{Limits, PrivateCredential, StatusLists};
    use registry_evidence_verifier::{
        status_list::encode,
        verifier::{EvidenceVerificationPolicyDocument, VerificationPolicyApiVersion},
    };
    let keys = FixtureIssuer::new(definitions());
    let holder = FixtureKey::generate();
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
        writer.send_replace(Some(Arc::new(jwt.into_bytes())));
        let answer = status.observe(now, limits).unwrap();
        assert_eq!(answer.outcome, state);
        assert!(answer.usable_until.unwrap() <= now.timestamp() + 85);
    }
    writer.send_replace(Some(Arc::new(b"unverifiable".to_vec())));
    assert_eq!(
        status.observe(now, limits).unwrap().outcome,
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
            owner
                .interact(&server, &initial.handle, json!({"type":event}))
                .await;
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
