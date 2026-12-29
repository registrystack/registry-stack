// SPDX-License-Identifier: Apache-2.0
// Private test entry point in the product's existing operations::wallet fixture.
// The issuer, PostgreSQL owner, grants, portal and holder are the product's own.
// Only the participant handles the credential and its proof.
use registry_evidence_client::operations::{PrivateCredential, StatusLists, StatusSnapshot};
use tokio::sync::watch;

const LIST: &str = "https://provider.example.org/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";
const UNCHECKED_REFERENCE: &str = "asset-2";
type Updates = watch::Sender<Option<Arc<StatusSnapshot>>>;

// Register a distinct, audience-scoped credential before the wallet ever receives an offer.
async fn registered_status(owner: &Owner, until: i64) -> (impl Fn(bool) -> Grant, Updates) {
    use registry_evidence_verifier::verifier::{
        EvidenceVerificationPolicyDocument, VerificationPolicyApiVersion,
    };
    let nonce = registry_evidence_client::nonce::RequestNonce::generate()
        .unwrap()
        .as_str()
        .to_owned();
    let mut evidence = holder_bound_evidence(0, &owner.holder.holder_public_key());
    evidence.subject_binding = SubjectBindingMode::AudienceScoped;
    evidence.audience = Some(PRESENTATION_AUDIENCE.into());
    evidence.request_nonce = Some(nonce.clone());
    let mut input = issuance_input(&evidence, None, &BTreeMap::new()).unwrap();
    input.status = Some(json!({"status_list":{"uri":LIST,"idx":1}}));
    let policy = EvidenceVerificationPolicyDocument {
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
    let signer =
        SdJwtIssuer::from_jwk(PrivateJwk::parse(&owner.issuer.signing_key).unwrap()).unwrap();
    let credential = zeroize::Zeroizing::new(signer.issue(input).await.unwrap().jwt);
    let keys = owner.issuer.trusted_jwks();
    let (writer, reader) = watch::channel(None);
    let grant = move |check_list: bool| {
        let mut template = request(Kind::Status, "template");
        let lists = if check_list {
            StatusLists::Require(reader.clone())
        } else {
            template.credential_ref = Some(UNCHECKED_REFERENCE.into());
            StatusLists::NotChecked
        };
        let source = PrivateCredential::new(
            credential.as_bytes().to_vec(),
            policy.clone(),
            keys.clone(),
            lists,
        )
        .unwrap();
        Grant::new(
            &template,
            principal("operator"),
            None,
            Capability::Status(Box::new(source)),
            until,
            120,
            180,
        )
        .unwrap()
    };
    (grant, writer)
}

fn publish(owner: &Owner, updates: &Updates, bits: u8) {
    use registry_evidence_verifier::status_list::encode;
    let at = Utc::now();
    let token = signed_jwt(
        &owner.issuer.signing_key,
        json!({"alg":"ES256","typ":"statuslist+jwt","kid":owner.issuer.signing_public["kid"]}),
        json!({"sub":LIST,"iat":at.timestamp(),"exp":at.timestamp()+85,"ttl":60,
               "status_list":{"bits":2,"lst":URL_SAFE_NO_PAD.encode(encode(2,&[0,bits,0,0]).unwrap())}}),
    );
    updates.send_replace(Some(Arc::new(StatusSnapshot {
        fetched_at: at,
        token: token.into_bytes(),
    })));
}

async fn present_once(owner: &Owner, server: &TestServer, handle: &str, credential: &str) {
    let challenge = owner
        .interact(server, handle, json!({"type":"resume"}))
        .await;
    let proof = signed_jwt(
        &owner.holder.private,
        json!({"typ":"kb+jwt","alg":"ES256"}),
        json!({"nonce":challenge["nonce"],"aud":PRESENTATION_AUDIENCE,"iat":Utc::now().timestamp(),
        "sd_hash":URL_SAFE_NO_PAD.encode(presentation_disclosure_hash(credential))}),
    );
    let action = json!({"type":"present","presentation":format!("{credential}{proof}")});
    owner.interact(server, handle, action.clone()).await;
    assert_eq!(
        owner.attempt(server, handle, action).await.status_code(),
        StatusCode::CONFLICT
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flow_participant() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let mut pipe = UnixStream::connect(std::env::var_os("FLOW_PARTICIPANT").unwrap()).unwrap();
    let owner = Owner::new();
    let until = Utc::now().timestamp() + 590;
    let (status, updates) = registered_status(&owner, until).await;
    let launch = || {
        let mut limits = store_support::bounds();
        limits.offer_lifetime_seconds = 30;
        owner.install(vec![status(true), status(false)], 0, Keys::default(), limits)
    };
    let mut server = launch().await;
    let data = json!({
        "endpoint":server.server_url("/").unwrap().as_str(), "token":bearer(&owner.auth,"operator"),
        "resource":ADOPTER_ORIGIN,"keys":owner.issuer.trusted_jwks(),"availableUntil":until,
        "generation":owner.generation,"concept":CONCEPT,"evidenceType":EVIDENCE_TYPE,
        "template":request(Kind::Status,"template"),"uncheckedCredentialRef":UNCHECKED_REFERENCE
    });
    writeln!(pipe, "{data}").unwrap();
    let mut access = None;
    let mut issued = None;
    for line in BufReader::new(pipe.try_clone().unwrap()).lines() {
        let cmd: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let handle = cmd["handle"].as_str().unwrap_or("");
        match cmd["action"].as_str().unwrap() {
            "claim" => {
                let details = owner
                    .interact(&server, handle, json!({"type":"resume"}))
                    .await;
                let form = token_form(&offered_code(&details));
                let response = server.post(TOKEN_PATH).form(&form).await;
                assert_eq!(response.status_code(), StatusCode::OK);
                access = Some(
                    response.json::<Value>()["access_token"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                );
                assert_ne!(
                    server.post(TOKEN_PATH).form(&form).await.status_code(),
                    StatusCode::OK
                );
            }
            "issue" => {
                let token = access.take().unwrap();
                let challenge = nonce(&server, NONCE_PATH).await;
                let proof = inline_jwk_proof(
                    &owner.holder,
                    owner.holder.public.clone(),
                    "ES256",
                    &challenge,
                    Utc::now().timestamp(),
                );
                let response =
                    credential_request(&server, CREDENTIAL_PATH, &token, vec![proof.clone()]).await;
                assert_eq!(response.status_code(), StatusCode::OK);
                let body = response.json::<Value>();
                let credentials = body["credentials"].as_array().unwrap();
                assert_eq!(credentials.len(), 1);
                issued = Some(zeroize::Zeroizing::new(
                    credentials[0]["credential"].as_str().unwrap().to_owned(),
                ));
                drop(response);
                assert_ne!(
                    credential_request(&server, CREDENTIAL_PATH, &token, vec![proof])
                        .await
                        .status_code(),
                    StatusCode::OK
                );
            }
            "present" => {
                let credential = issued.take().unwrap();
                present_once(&owner, &server, handle, &credential).await;
            }
            "decline" => {
                owner
                    .interact(&server, handle, json!({"type":"decline"}))
                    .await;
            }
            "expired" => assert_eq!(
                owner
                    .attempt(&server, handle, json!({"type":"resume"}))
                    .await
                    .status_code(),
                StatusCode::CONFLICT
            ),
            "current" => publish(&owner, &updates, 0),
            "suspended" => publish(&owner, &updates, 2),
            "revoked" => publish(&owner, &updates, 1),
            "restart" => {
                drop(server);
                server = launch().await;
                let endpoint = server.server_url("/").unwrap();
                writeln!(pipe, "{}", json!({"endpoint":endpoint.as_str()})).unwrap();
                continue;
            }
            "stop" => break,
            _ => panic!("unexpected participant command"),
        }
        let counts = json!({"issuerCalls":owner.issuer.call_count(),
                            "operations":postgres::count(&owner.schema, "operations").await,
                            "offers":postgres::count(&owner.schema, "offer_ledgers").await});
        writeln!(pipe, "{counts}").unwrap();
    }
}
