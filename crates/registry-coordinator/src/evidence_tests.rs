// SPDX-License-Identifier: Apache-2.0
//! Exercise the actual client and portable verifier across the public HTTP wire.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use registry_platform_config::SecretProvider;
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm};
use std::{
    fs,
    io::Write as _,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request, ResponseTemplate,
};

const TRACE: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn write(path: &std::path::Path, text: &[u8]) {
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text)
        .unwrap();
}

#[tokio::test]
async fn only_one_exact_audience_scoped_answer_supplies_a_finding() {
    let (server, key, root, config, secrets) = fixture().await;

    assert!(
        EvidenceConnection::new(&config, secrets.clone(), PeerPolicy::RefuseDevelopmentPeer)
            .is_err()
    );
    let mut remote = config.clone();
    remote.base_url = "https://example.invalid/".parse().unwrap();
    assert!(
        EvidenceConnection::new(&remote, secrets.clone(), PeerPolicy::AcceptDevelopmentPeer)
            .is_err()
    );
    let connection =
        EvidenceConnection::new(&config, secrets, PeerPolicy::AcceptDevelopmentPeer).unwrap();
    let question: Question = serde_json::from_value(json!({
        "requirement":"urn:test:requirement","purpose":"membership","evidenceType":"urn:test:type",
        "configurationRevision":format!("sha256:{}", "1".repeat(64)),
        "concept":"urn:test:membership", "maximumObservationAgeSeconds":60,
        "subjects":[{"role":"household","profile":"household-id","field":"id"},
                    {"role":"candidate","profile":"person-id","field":"id"}]
    }))
    .unwrap();
    let run = Uuid::new_v4();
    let visit = Visit {
        run_id: run,
        step: "check",
        question: &question,
    };
    let input = json!({"application":"A","revision":"2"});
    let pin = |id| format!("urn:evidence:subject:v1_{}", B64.encode([id; 32]));
    let subjects =
        json!([{"role":"household","binding":pin(1u8)},{"role":"candidate","binding":pin(2u8)}]);
    let enrollment = json!({"runId":run,"step":"check","submission":input,
        "expiresAt":Utc::now()+chrono::Duration::hours(1),
        "subjects":[{"role":"household","selector":"scoped-home","binding":pin(1u8)},
                    {"role":"candidate","selector":"scoped-person","binding":pin(2u8)}]});
    let records = json!({"target":config.target(),"question":question,"records":[enrollment]});
    let save = |value: &Value| {
        write(
            &root.path().join("enrollments"),
            &serde_json::to_vec(value).unwrap(),
        )
    };
    for pointer in [
        "/records/0/subjects/0/binding",
        "/records/0/subjects/1/binding",
        "/records/0/runId",
        "/records/0/step",
        "/records/0/submission/revision",
        "/records/0/subjects/1/role",
        "/target/baseUrl",
        "/question/purpose",
        "/question/subjects/0/profile",
    ] {
        let mut bad = records.clone();
        *bad.pointer_mut(pointer).unwrap() = json!("");
        save(&bad);
        assert!(
            connection.prepare(&input, visit).await.is_none(),
            "{pointer}"
        );
    }
    save(&records);
    let frozen = connection.prepare(&input, visit).await.unwrap();
    let mut changed = records.clone();
    changed["records"][0]["subjects"][1]["selector"] = json!("another-person");
    save(&changed);
    assert!(matches!(
        connection.dispatch(&input, visit, &frozen).await,
        CallOutcome::Refused { .. }
    ));
    assert!(server.received_requests().await.unwrap().is_empty());
    save(&records);
    let mut previous_nonce = String::new();
    for variant in [
        "member",
        "negative",
        "swapped",
        "wrong-person",
        "wrong-household",
        "old-nonce",
        "stale",
        "expired",
        "wrong-revision",
        "wrong-audience",
        "wrong-concept",
        "bad-signature",
        "withheld",
    ] {
        let subjects = subjects.clone();
        let key = key.clone();

        let revision = question.configuration_revision.clone();
        let prior = previous_nonce.clone();
        Mock::given(method("POST")).and(path("/v1/evidence"))
            .respond_with(move |req:&Request| {
                if variant == "withheld" {
                    return ResponseTemplate::new(422).insert_header("traceparent",TRACE).set_body_raw(
                        json!({"type":"https://id.registrystack.org/problems/registry-evidence/evidence/unavailable",
                            "title":"Evidence could not be produced","status":422,"detail":"private-source-diagnostic",
                            "code":"evidence.unavailable","traceId":"4bf92f3577b34da6a3ce929d0e0e4736"}).to_string(),
                        "application/problem+json");
                }
                let body:Value=req.body_json().unwrap();
                let stamp=|s| (Utc::now()+chrono::Duration::seconds(s)).to_rfc3339_opts(chrono::SecondsFormat::Secs,true);
                let mut payload=json!({"schema":"registry.assertion-evidence/v1","assuranceProfile":"local",
                    "subjectBinding":"audience-scoped","channel":"source","requestNonce":body["requestNonce"],
                    "id":"urn:test:private-evidence-id","type":"Evidence","supportsRequirement":"urn:test:requirement",
                    "isConformantTo":"urn:test:type","issuedBy":"urn:test:issuer","providedBy":"urn:test:authority",
                    "issuedAt":stamp(-1),"observedAt":stamp(-2),"validUntil":stamp(100),"purpose":"membership",
                    "audience":"urn:test:service","configurationRevision":revision,"subjects":subjects,
                    "supportedValues":[{"providesValueFor":"urn:test:membership","value":variant!="negative"}]});
                match variant {
                    "swapped"=>{
                        payload["subjects"][0]["role"]=json!("candidate");
                        payload["subjects"][1]["role"]=json!("household");
                    }
                    "wrong-household"=>payload["subjects"][0]["binding"]=json!(pin(4u8)),
                    "wrong-person"=>payload["subjects"][1]["binding"]=json!(pin(3u8)),
                    "old-nonce"=>payload["requestNonce"]=json!(prior),
                    "expired"=>payload["validUntil"]=json!(stamp(-1)),
                    "stale"=>payload["observedAt"]=json!(stamp(-65)),
                    "wrong-revision"=>payload["configurationRevision"]=json!(format!("sha256:{}", "2".repeat(64))),
                    "wrong-audience"=>payload["audience"]=json!("urn:test:another"),
                    "wrong-concept"=>payload["supportedValues"][0]["providesValueFor"]=json!("urn:test:another"),
                    _=>{}
                }
                signed_response(&key,payload,variant=="bad-signature")
            }).expect(1).mount(&server).await;
        let outcome = connection.dispatch(&input, visit, &frozen).await;
        match outcome {
            CallOutcome::Success(value) if matches!(variant, "member" | "negative") => {
                assert_eq!(value["finding"], variant == "member");
                assert_eq!(value.as_object().unwrap().len(), 4);
                assert!(connection.current(&input, visit, &frozen, &value).await);
                save(&changed);
                assert!(!connection.current(&input, visit, &frozen, &value).await);
                save(&records);
                let mut expired = value;
                expired["usableUntil"] = json!(Utc::now());
                assert!(!connection.current(&input, visit, &frozen, &expired).await);
            }
            CallOutcome::Uncertain { code } if !matches!(variant, "member" | "negative") => {
                assert_eq!(code, "evidence-not-established")
            }
            _ => panic!("unexpected outcome for {variant}"),
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request: Value = requests[0].body_json().unwrap();
        let nonce = request["requestNonce"].as_str().unwrap();
        assert!(nonce != previous_nonce);
        previous_nonce = nonce.into();
        assert!(
            request
                == json!({"requestNonce":nonce,"purpose":"membership",
            "requirement":"urn:test:requirement","expectedConfigurationRevision":question.configuration_revision,
            "subjects":[{"role":"household","selector":{"profile":"household-id","values":{"id":"scoped-home"}}},
                        {"role":"candidate","selector":{"profile":"person-id","values":{"id":"scoped-person"}}}]})
        );
        server.verify().await;
        server.reset().await;
    }
}

async fn fixture() -> (
    MockServer,
    registry_platform_crypto::PrivateJwk,
    tempfile::TempDir,
    EvidenceConfig,
    Arc<SecretResolver>,
) {
    let server = MockServer::start().await;
    let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let kid = key.public().jkt().unwrap();
    key.kid = Some(kid.clone());
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    write(
        &root.path().join("trusted"),
        &serde_json::to_vec(&json!({"keys":[key.public()]})).unwrap(),
    );
    write(&root.path().join("credential"), b"synthetic-test-caller");
    let config: EvidenceConfig = serde_json::from_value(json!({
        "baseUrl":server.uri(), "issuedBy":"urn:test:issuer", "providedBy":"urn:test:authority",
        "audience":"urn:test:service","trustedKeyId":kid, "trustedJwksRef":"secret:file/trusted",
        "tokenRef":"secret:file/credential","enrollmentsRef":"secret:file/enrollments"
    }))
    .unwrap();
    let secrets = Arc::new(SecretResolver::new([SecretProvider::File], root.path()).unwrap());
    (server, key, root, config, secrets)
}
fn signed_response(
    key: &registry_platform_crypto::PrivateJwk,
    payload: Value,
    invalid: bool,
) -> ResponseTemplate {
    let protected = B64.encode(
        json!({"alg":"ES256","kid":key.kid,"typ":"evidence+jws","cty":"application/evidence+json"})
            .to_string(),
    );
    let payload = B64.encode(payload.to_string());
    let mut signature = sign(format!("{protected}.{payload}").as_bytes(), key).unwrap();
    if invalid {
        signature[0] ^= 1;
    }
    ResponseTemplate::new(200)
        .insert_header("traceparent", TRACE)
        .set_body_raw(
            json!({"protected":protected,"payload":payload,
        "signature":B64.encode(signature)})
            .to_string(),
            "application/jose+json",
        )
}

#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn a_restart_consumes_only_the_committed_fresh_finding_and_never_resends() {
    use crate::{
        adapters::HttpAdapters, definition::Definition, runtime::RuntimeConfig, store::Store,
        worker::Worker,
    };
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    let (server, key, root, target, _) = fixture().await;
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/household-membership");
    let definition = Definition::load(&project).unwrap();
    // Runtime config refuses symlinks in any path component (including
    // the default /var temporary directory on macOS).
    let directory = root.path().canonicalize().unwrap();
    let file = directory.join("config.yaml");
    let configured = fs::read_to_string(project.join("runtime.yaml"))
        .unwrap()
        .replace(
            "/run/registry-coordinator/secrets",
            directory.to_str().unwrap(),
        )
        .replace("http://127.0.0.1:9011/", target.base_url.as_str())
        .replace("urn:example:household-register", target.issued_by.as_str())
        .replace(
            "urn:example:household-authority",
            target.provided_by.as_str(),
        )
        .replace("urn:example:membership-office", target.audience.as_str())
        .replace(&"A".repeat(43), target.trusted_key_id.as_str())
        .replace("membership-token", "credential")
        .replace("membership-public-keys", "trusted")
        .replace("confirmed-submissions", "enrollments");
    write(&file, configured.as_bytes());
    let production = RuntimeConfig::load(&file).unwrap();
    assert_eq!(
        production.validate_evidence_targets().unwrap_err().code,
        "coordinator.evidence.unavailable"
    );
    assert!(HttpAdapters::new(&production).is_err());
    let runtime = RuntimeConfig::load_with_posture(
        &file,
        DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        },
    )
    .unwrap();
    runtime.validate_evidence_targets().unwrap();
    let digest = runtime.binding_digest_for(&definition.workflow).unwrap();
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable database");
    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    store.migrate().await.unwrap();
    let restart = |store: &Arc<Store>| {
        Worker::new(
            store.clone(),
            Arc::new(HttpAdapters::new(&runtime).unwrap()),
        )
    };
    let input = json!({"application":"A","revision":"2"});
    let pin = |id| format!("urn:evidence:subject:v1_{}", B64.encode([id; 32]));
    // ExternalId bounds Unicode characters. The client separately bounds
    // UTF-8 bytes. A local preparation refusal cannot be a lost exchange.
    let overlong = directory.join("overlong");
    fs::create_dir(&overlong).unwrap();
    fs::copy(
        project.join("procedure.bpmn"),
        overlong.join("procedure.bpmn"),
    )
    .unwrap();
    fs::write(
        overlong.join("workflow.yaml"),
        fs::read_to_string(project.join("workflow.yaml"))
            .unwrap()
            .replace(
                "urn:example:is-member",
                &format!("urn:{}", "界".repeat(508)),
            ),
    )
    .unwrap();
    let bad_definition = Definition::load(&overlong).unwrap();
    for variant in [
        "member",
        "nonmember",
        "withdrawn",
        "uncertain",
        "interrupted",
        "missing",
        "overlong",
        "expired",
    ] {
        let definition = if variant == "overlong" {
            &bad_definition
        } else {
            &definition
        };
        let question = definition.workflow.operations["check-membership"]
            .evidence
            .as_ref()
            .unwrap();
        let expires =
            Utc::now() + chrono::Duration::hours(if variant == "expired" { -1 } else { 1 });
        let run = store
            .admit(definition, input.clone(), "producer", variant, &digest)
            .await
            .unwrap();
        let record = json!({"runId":run,"step":"check","submission":input,"expiresAt":expires,
            "subjects":[{"role":"household","selector":"scoped-home","binding":pin(1u8)},
                        {"role":"candidate","selector":"scoped-person","binding":pin(2u8)}]});
        let save = |records: Value| {
            write(
                &root.path().join("enrollments"),
                &serde_json::to_vec(
                    &json!({"target":target.target(),"question":question,"records":records}),
                )
                .unwrap(),
            )
        };
        save(if variant == "missing" {
            json!([])
        } else {
            json!([record])
        });
        let key = key.clone();
        let revision = question.configuration_revision.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let received = entered.clone();
        Mock::given(method("POST")).and(path("/v1/evidence")).respond_with(move |request:&Request|{
            if variant=="interrupted" {
                received.notify_one();
                return ResponseTemplate::new(503).set_delay(Duration::from_secs(30));
            }
            if variant=="uncertain" {return ResponseTemplate::new(503);}
            let stamp=|s| (Utc::now()+chrono::Duration::seconds(s)).to_rfc3339_opts(chrono::SecondsFormat::Secs,true);
            signed_response(&key,json!({
                "schema":"registry.assertion-evidence/v1","assuranceProfile":"local","subjectBinding":"audience-scoped",
                "channel":"source","requestNonce":request.body_json::<Value>().unwrap()["requestNonce"],
                "id":"urn:test:private-evidence-id","type":"Evidence","supportsRequirement":"urn:example:household-membership:v1",
                "isConformantTo":"urn:example:membership-assertion","issuedBy":"urn:test:issuer","providedBy":"urn:test:authority",
                "issuedAt":stamp(-1),"observedAt":stamp(-2),"validUntil":stamp(100),"purpose":"confirm-membership",
                "audience":"urn:test:service","configurationRevision":revision,
                "subjects":[{"role":"household","binding":pin(1u8)},{"role":"candidate","binding":pin(2u8)}],
                "supportedValues":[{"providesValueFor":"urn:example:is-member","value":variant!="nonmember"}]
            }),false)
        }).mount(&server).await;
        let store = if variant == "interrupted" {
            // Stop between provider receipt and the local checkpoint. The next
            // process must not treat the missing response as permission to resend.
            let worker = restart(&store);
            let sending = tokio::spawn(async move { worker.tick().await });
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("provider received the request");
            sending.abort();
            assert!(sending.await.unwrap_err().is_cancelled());
            let (client, driver) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(async move { driver.await.unwrap() });
            assert_eq!(client.execute(&format!(
                "UPDATE {namespace}.jobs SET attempt_started_at=clock_timestamp()-interval '60 seconds',
                 lease_expires_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND state='leased'"
            ), &[&run]).await.unwrap(), 1);
            Arc::new(Store::connect(&url, &namespace).await.unwrap())
        } else {
            assert!(restart(&store).tick().await.unwrap());
            store.clone()
        };
        assert_eq!(
            store
                .admit(definition, input.clone(), "producer", variant, &digest)
                .await
                .unwrap(),
            run
        );
        if variant == "withdrawn" {
            save(json!([]));
        }
        for _ in 0..4 {
            if !restart(&store).tick().await.unwrap() {
                break;
            }
        }
        let status = store.status(run).await.unwrap();
        match variant {
            "member" | "nonmember" => {
                assert_eq!(status.outcome.as_deref(), Some(variant), "{status:?}")
            }
            _ => {
                assert!(status.outcome.is_none());
                assert_eq!(status.state, "attention", "{status:?}");
                if matches!(variant, "uncertain" | "interrupted") {
                    assert!(status.uncertain);
                    assert!(
                        !store
                            .inspect(run, &digest)
                            .await
                            .unwrap()
                            .recovery
                            .retry_allowed
                    );
                    assert!(store.retry_same(run, &digest).await.is_err());
                } else if matches!(variant, "missing" | "overlong" | "expired") {
                    assert!(!status.uncertain, "{variant}");
                    store.retry_same(run, &digest).await.unwrap();
                    assert!(restart(&store).tick().await.unwrap());
                    let again = store.status(run).await.unwrap();
                    assert!(!again.uncertain && again.outcome.is_none());
                    assert_eq!(again.state, "attention");
                }
            }
        }
        let report = serde_json::to_string(&store.inspect(run, &digest).await.unwrap()).unwrap();
        for canary in [
            "scoped-home",
            "scoped-person",
            "urn:evidence:subject",
            "private-evidence-id",
            "synthetic-test-caller",
        ] {
            assert!(!report.contains(canary));
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            usize::from(!matches!(variant, "missing" | "overlong" | "expired"))
        );
        server.reset().await;
    }
}
