//! Credential status issuance over a real ledger, through the HTTP router.
//!
//! Each test starts a runtime whose bundle declares `credentialStatus` on the
//! holder-bound adult-status requirement and whose runtime file points the
//! `credentialStatus` block at a database of its own, created on the server
//! `EVIDENCE_STATUS_TEST_DATABASE_URL` names. Startup migrates that database;
//! the credentials it issues carry a `status_list` reference on the provider
//! origin, the public list route serves it, and a ledger transition reaches
//! the relying party's status check. A ledger that cannot be reached releases
//! nothing. Every test also searches the ledger tables, the audit journal and
//! the captured logs for the selector values, the record identifier and the
//! raw holder key thumbprints it used.

#[path = "../tests/status_support/logins.rs"]
mod logins;

use super::*;

use std::str::FromStr as _;

use registry_evidence_verifier::{
    model::HolderPublicKey,
    sdjwt_vc::holder_thumbprint,
    status_list::{CredentialStatusPolicy, StatusOutcome, StatusReference as VerifierReference},
    verifier::check_credential_status,
};

use crate::status::{
    EntryStatus, Provenance, ProvenanceText, ReasonCategory, ServedList, StatusEntry, StatusListId,
    TransitionOutcome, TransitionRequest,
};

const DATABASE_URL_VARIABLE: &str = "EVIDENCE_STATUS_TEST_DATABASE_URL";
pub(super) const PROVIDER_ORIGIN: &str = "https://evidence.invalid";
/// The selector values the requests carry. Distinct enough that a match in
/// any stored byte is this test's value and nothing else.
pub(super) const GIVEN_NAME: &str = "Canaryamina";
pub(super) const FAMILY_NAME: &str = "Canarydiallo";
pub(super) const BIRTH_DATE: &str = "1990-07-13";
/// A record identifier the source answers with beside the facts.
pub(super) const RECORD_CANARY: &str = "canary-record-5e90c3b8";
const CONCURRENT_ISSUANCES: usize = 20;

/// A database of the test's own on the disposable server.
pub(super) fn status_database_url() -> String {
    let server = std::env::var(DATABASE_URL_VARIABLE)
        .unwrap_or_else(|_| panic!("{DATABASE_URL_VARIABLE} must name a test database server"));
    let name = format!("evidence_status_e2e_{}", uuid::Uuid::new_v4().simple());
    let config = tokio_postgres::Config::from_str(&server).expect("the server URL parses");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("an executor for the database setup");
    rt.block_on(async {
        let (client, connection) = config
            .connect(tokio_postgres::NoTls)
            .await
            .expect("the test server accepts the administrator");
        tokio::spawn(connection);
        client
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .expect("the test database is created");
    });
    let mut url = url::Url::parse(&server).expect("the server URL is a URL");
    url.set_path(&format!("/{name}"));
    url.to_string()
}

/// A plaintext administrator connection to `url`'s database.
pub(super) async fn administrator(url: &str) -> tokio_postgres::Client {
    let config = tokio_postgres::Config::from_str(url).expect("the database URL parses");
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .expect("the test database accepts the administrator");
    tokio::spawn(connection);
    client
}

/// The holder-bound batch acceptance deployment with `credentialStatus`
/// declared on adult-status and the runtime block pointed at `database_url`.
pub(super) async fn status_acceptance(database_url: &str) -> PreparedAcceptance {
    let prepared = prepare_acceptance("subject-binding-secret-canary-32-bytes-minimum").await;
    make_writable(&prepared.bundle_root);
    let configuration_path = prepared.bundle_root.join("evidence.yaml");
    mutate_acceptance_configuration(&configuration_path, |configuration| {
        // The test server speaks plaintext on loopback, which only the local
        // assurance profile admits for the status database.
        configuration["assuranceProfile"] = json!("local");
        configuration["service"]["providerId"] = json!(PROVIDER_ORIGIN);
        configuration["rateLimits"]["requestsPerPrincipalPerMinute"] = json!(600);
        configuration["rateLimits"]["burstPerPrincipal"] = json!(100);
        let formats = json!([
            "signed-jws",
            "unsigned-json",
            "sd-jwt-vc",
            "sd-jwt-vc-batch"
        ]);
        configuration["responseFormats"] = formats.clone();
        configuration["maximumHolderBoundBatchSize"] = json!(4);
        let grant = configuration_grant_mut(
            configuration,
            "statutory-caseworker-v1",
            "urn:example:fixture:requirement:adult-status:v1",
            "fixture-eligibility",
        );
        grant["responseFormats"] = formats;
        grant["subjectBindingModes"] = json!(["holder-bound"]);
        let requirement = configuration_requirement_mut(configuration, "adult-status");
        requirement["subjectBinding"] = json!("holder-bound");
        // A requirement that declares status offers only representations
        // that carry it.
        requirement["representations"] = json!(["sd-jwt-vc", "sd-jwt-vc-batch"]);
        requirement["credentialStatus"] = json!({});
    });
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);

    let secrets = prepared.temporary.path().join("secrets");
    let (migration, runtime) = logins::split_logins(&administrator(database_url).await).await;
    write_secret(&secrets, "status-runtime-url", &runtime.url(database_url));
    write_secret(
        &secrets,
        "status-migration-url",
        &migration.url(database_url),
    );
    write_secret(
        &secrets,
        "status-pseudonym-key",
        "status-pseudonym-key-32-bytes-minimum-value",
    );
    write_secret(
        &secrets,
        "status-holder-digest-key",
        "status-holder-digest-key-32-bytes-minimum-value",
    );
    make_file_writable(&prepared.runtime_path);
    let mut runtime = fs::read_to_string(&prepared.runtime_path).expect("runtime file reads");
    runtime.push_str(
        "credentialStatus:
  database:
    runtimeUrlRef: secret:file/status-runtime-url
    migrationUrlRef: secret:file/status-migration-url
    transport: loopback-plaintext
  pseudonymKeys:
    current:
      version: 1
      keyRef: secret:file/status-pseudonym-key
  holderDigestKeys:
    current:
      version: 1
      keyRef: secret:file/status-holder-digest-key
",
    );
    fs::write(&prepared.runtime_path, runtime).expect("runtime file is written");
    make_file_read_only(&prepared.runtime_path);
    prepared
}

/// Answer every adult-status lookup as one match carrying a record
/// identifier beside the fact.
pub(super) async fn mount_canary_source(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "date_of_birth": BIRTH_DATE,
            "id": RECORD_CANARY
        })))
        .mount(server)
        .await;
}

fn canary_request(holder_keys: Value) -> Value {
    let mut body = serde_json::to_value(request(
        "urn:example:fixture:requirement:adult-status:v1",
        "fixture-eligibility",
        vec![requested_subject(
            "subject",
            "person-demographics-v1",
            Some([
                ("given_name", GIVEN_NAME),
                ("family_name", FAMILY_NAME),
                ("birth_date", BIRTH_DATE),
            ]),
        )],
    ))
    .expect("request serializes");
    body["holderKeys"] = holder_keys;
    body
}

/// The raw thumbprints of the first `count` batch holder keys, as base64url
/// text and as the bytes it encodes.
pub(super) fn holder_thumbprints(count: usize) -> Vec<(String, Vec<u8>)> {
    batch_holder_keys(count)
        .as_array()
        .expect("holder keys are an array")
        .iter()
        .map(|key| {
            let key: HolderPublicKey =
                serde_json::from_value(key.clone()).expect("the holder key parses");
            let text = holder_thumbprint(&key).expect("the holder key has a thumbprint");
            let bytes = URL_SAFE_NO_PAD
                .decode(&text)
                .expect("the thumbprint is base64url");
            (text, bytes)
        })
        .collect()
}

/// The `status` member of one issued SD-JWT VC.
pub(super) fn status_of(credential: &str) -> Value {
    let issued = credential
        .split('~')
        .next()
        .expect("the credential has a JWS");
    let payload = URL_SAFE_NO_PAD
        .decode(issued.split('.').nth(1).expect("the JWS has a payload"))
        .expect("the payload decodes");
    let payload: Value = serde_json::from_slice(&payload).expect("the payload parses");
    payload["status"].clone()
}

/// The ledger entry a status reference names, checked to sit on the
/// provider origin's list route.
pub(super) fn entry_of(status: &Value) -> (StatusEntry, String) {
    let reference = &status["status_list"];
    let uri = reference["uri"].as_str().expect("the reference has a uri");
    let prefix = format!("{PROVIDER_ORIGIN}/status/v1/lists/");
    let list_id = uri
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("the list sits on the provider origin: {uri}"));
    let idx = reference["idx"].as_u64().expect("the reference has an idx");
    let entry = StatusEntry::new(
        StatusListId::parse(list_id).expect("the list identifier parses"),
        u32::try_from(idx).expect("the index fits"),
    );
    (entry, uri.to_owned())
}

/// What a relying party reads for `status`: the list fetched from the public
/// route, checked with the verifier against the provider's key set.
pub(super) async fn relying_party_reads(
    http: &TestServer,
    runtime: &EvidenceRuntime,
    status: &Value,
) -> StatusOutcome {
    let reference = VerifierReference::for_credential(status, PROVIDER_ORIGIN)
        .expect("the reference is on the provider origin");
    let (_, uri) = entry_of(status);
    let list = http.get(&uri[PROVIDER_ORIGIN.len()..]).await;
    list.assert_status_ok();
    assert_eq!(list.header("content-type"), "application/statuslist+jwt");
    check_credential_status(
        &reference,
        Some(list.as_bytes()),
        runtime.jwks(),
        &[],
        Utc::now(),
        &CredentialStatusPolicy::default(),
    )
}

pub(super) async fn transition(runtime: &EvidenceRuntime, entry: &StatusEntry, to: EntryStatus) {
    let status = runtime
        .credential_status()
        .expect("the runtime opened its status ledger");
    let outcome = status
        .ledger()
        .apply_transition(
            status.reserved(),
            &TransitionRequest {
                entry: entry.clone(),
                to,
                reason: ReasonCategory::new("test-category").unwrap(),
                provenance: Provenance::Operator {
                    principals: vec![ProvenanceText::new("operator-a").unwrap()],
                    case_reference: ProvenanceText::new("case-a").unwrap(),
                },
                source_time: None,
            },
        )
        .await
        .expect("the transition applies");
    assert!(
        matches!(outcome, TransitionOutcome::Applied { .. }),
        "{outcome:?}"
    );
}

pub(super) async fn issue(
    http: &TestServer,
    accept: &str,
    holder_keys: Value,
) -> axum_test::TestResponse {
    http.post("/v1/evidence")
        .add_header("authorization", format!("Bearer {}", access_token(None)))
        .add_header("accept", accept)
        .json(&canary_request(holder_keys))
        .await
}

/// Every row of every ledger table, as PostgreSQL renders it to text: bytea
/// as hex, timestamps and identifiers as written.
pub(super) async fn ledger_text(database_url: &str) -> String {
    let client = administrator(database_url).await;
    let tables = client
        .query(
            "SELECT format('%I.%I', table_schema, table_name) FROM information_schema.tables \
             WHERE table_schema = 'evidence_status' AND table_type = 'BASE TABLE'",
            &[],
        )
        .await
        .expect("the ledger tables list");
    assert!(!tables.is_empty(), "startup created the ledger tables");
    let mut text = String::new();
    for table in tables {
        let name: String = table.get(0);
        for row in client
            .query(&format!("SELECT row_to_json(t)::text FROM {name} t"), &[])
            .await
            .expect("the ledger table reads")
        {
            text.push_str(row.get::<_, &str>(0));
            text.push('\n');
        }
    }
    text
}

/// Fail if any canary this test used appears in `haystack`.
pub(super) fn assert_no_canary(place: &str, haystack: &str, thumbprints: &[(String, Vec<u8>)]) {
    let lower = haystack.to_ascii_lowercase();
    for canary in [GIVEN_NAME, FAMILY_NAME, BIRTH_DATE, RECORD_CANARY] {
        assert!(
            !lower.contains(&canary.to_ascii_lowercase()),
            "{place} holds the value {canary}"
        );
    }
    for (text, bytes) in thumbprints {
        assert!(!haystack.contains(text), "{place} holds a raw thumbprint");
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(
            !lower.contains(&hex),
            "{place} holds a raw thumbprint's bytes"
        );
    }
}

/// A single SD-JWT VC and a batch each carry status on the provider origin;
/// the list route reads them valid; a ledger transition, once republished,
/// reads suspended and then revoked. The journey stores and logs no
/// selector value, record identifier or raw holder key thumbprint.
#[test]
fn issued_credentials_carry_status_that_a_transition_reaches() {
    let database_url = status_database_url();
    let thumbprints = holder_thumbprints(3);
    let audit_slot = Arc::new(Mutex::new(String::new()));
    let (slot, url) = (Arc::clone(&audit_slot), database_url.clone());
    let logs = capture_evidence_logs(move || async move {
        let prepared = status_acceptance(&url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = runtime_for(&prepared).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime)));

        let single = issue(&http, EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)).await;
        single.assert_status_ok();
        let single = status_of(&single.text());
        let batch = issue(
            &http,
            EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE,
            batch_holder_keys(3),
        )
        .await;
        batch.assert_status_ok();
        let batch: SdJwtVcBatchEnvelope =
            serde_json::from_str(&batch.text()).expect("the batch envelope parses");
        let members = batch
            .credentials
            .iter()
            .map(|credential| status_of(credential))
            .collect::<Vec<_>>();
        assert_eq!(members.len(), 3);
        let mut entries = BTreeSet::new();
        for status in std::iter::once(&single).chain(&members) {
            let (entry, _) = entry_of(status);
            assert!(
                entries.insert((entry.list_id().as_str().to_owned(), entry.idx())),
                "two credentials share one status entry"
            );
        }

        runtime
            .publish_status_lists(Utc::now())
            .await
            .expect("a publisher is attached")
            .expect("the lists publish");
        for status in std::iter::once(&single).chain(&members) {
            assert_eq!(
                relying_party_reads(&http, &runtime, status).await,
                StatusOutcome::Valid
            );
        }

        let (single_entry, _) = entry_of(&single);
        transition(&runtime, &single_entry, EntryStatus::Suspended).await;
        runtime
            .publish_status_lists(Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            relying_party_reads(&http, &runtime, &single).await,
            StatusOutcome::Suspended
        );
        assert_eq!(
            relying_party_reads(&http, &runtime, &members[0]).await,
            StatusOutcome::Valid,
            "a transition reaches only its own entry"
        );
        transition(&runtime, &single_entry, EntryStatus::Invalid).await;
        runtime
            .publish_status_lists(Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            relying_party_reads(&http, &runtime, &single).await,
            StatusOutcome::Revoked
        );
        // The journal lives in the fixture's temporary directory.
        *slot.lock().unwrap() =
            fs::read_to_string(&prepared.audit_path).expect("the audit journal reads");
    });
    let audit = audit_slot.lock().unwrap().clone();
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 2);
    let ledger = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(ledger_text(&database_url));
    assert_no_canary("the ledger", &ledger, &thumbprints);
    assert_no_canary("the audit journal", &audit, &thumbprints);
    let logs = serde_json::to_string(&logs).expect("the logs serialize");
    assert_no_canary("the logs", &logs, &thumbprints);
}

/// The first credential on a freshly opened list reads at once: its
/// issuance wakes the publication task, which publishes the new list long
/// before the publication interval ends.
#[test]
fn a_freshly_opened_list_is_served_without_waiting_for_the_publication_interval() {
    let database_url = status_database_url();
    let _logs = capture_evidence_logs(move || async move {
        let prepared = status_acceptance(&database_url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = runtime_for(&prepared).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime)));
        let publisher = Arc::clone(runtime.status_lists().expect("a publisher is attached"));
        assert!(publisher.settings().publication_interval >= Duration::from_secs(60));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move {
                runtime
                    .run_status_list_publication(async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        // The task's first publication finds no list; wait until it has
        // listed, so only a wake can publish the list the issuance opens.
        let unlisted = StatusListId::generate().unwrap();
        while publisher.served(&unlisted, Utc::now()) != ServedList::Unknown {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let issued = issue(&http, EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)).await;
        issued.assert_status_ok();
        let status = status_of(&issued.text());
        let (entry, _) = entry_of(&status);
        let deadline = Instant::now() + Duration::from_secs(60);
        while !matches!(
            publisher.served(entry.list_id(), Utc::now()),
            ServedList::Token { .. }
        ) {
            assert!(
                Instant::now() < deadline,
                "the fresh list was not published after its first issuance"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            relying_party_reads(&http, &runtime, &status).await,
            StatusOutcome::Valid
        );
        stop.send(()).unwrap();
        task.await.unwrap();
    });
}

/// With the ledger unreachable, issuance answers 503, releases no
/// credential and audits the failure under `credential-status`.
#[test]
fn an_unreachable_ledger_releases_nothing() {
    let database_url = status_database_url();
    let thumbprints = holder_thumbprints(3);
    let audit_slot = Arc::new(Mutex::new(String::new()));
    let (slot, url) = (Arc::clone(&audit_slot), database_url.clone());
    let logs = capture_evidence_logs(move || async move {
        let prepared = status_acceptance(&url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = runtime_for(&prepared).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime)));
        // Startup migrated the ledger; now take its schema away.
        administrator(&url)
            .await
            .batch_execute("ALTER SCHEMA evidence_status RENAME TO evidence_status_gone")
            .await
            .expect("the ledger schema is renamed");

        for (accept, keys) in [
            (EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)),
            (EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE, batch_holder_keys(3)),
        ] {
            let response = issue(&http, accept, keys).await;
            assert_eq!(
                response.status_code(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(response.header("content-type"), "application/problem+json");
            let text = response.text();
            assert!(
                !text.contains('~') && !text.contains("credentials"),
                "a credential left without its status entry"
            );
        }
        // The journal lives in the fixture's temporary directory.
        *slot.lock().unwrap() =
            fs::read_to_string(&prepared.audit_path).expect("the audit journal reads");
    });
    let audit = audit_slot.lock().unwrap().clone();
    assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 0);
    assert_eq!(audit.matches("\"decision\":\"signing-failure\"").count(), 2);
    assert_eq!(
        audit
            .matches("\"safeErrorCategory\":\"credential-status\"")
            .count(),
        2
    );
    assert_no_canary("the audit journal", &audit, &thumbprints);
    let logs = serde_json::to_string(&logs).expect("the logs serialize");
    assert_no_canary("the logs", &logs, &thumbprints);
}

/// Twenty issuances at once each get their own status entry.
#[test]
fn concurrent_issuances_get_distinct_entries() {
    let database_url = status_database_url();
    let _logs = capture_evidence_logs(move || async move {
        let prepared = status_acceptance(&database_url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = runtime_for(&prepared).await;
        let http = Arc::new(TestServer::new(build_app(Arc::clone(&runtime))));
        let mut issuances = tokio::task::JoinSet::new();
        for _ in 0..CONCURRENT_ISSUANCES {
            let http = Arc::clone(&http);
            issuances.spawn(async move {
                issue(&http, EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)).await
            });
        }
        let mut entries = BTreeSet::new();
        while let Some(response) = issuances.join_next().await {
            let response = response.expect("the issuance task completes");
            response.assert_status_ok();
            let (entry, _) = entry_of(&status_of(&response.text()));
            entries.insert((entry.list_id().as_str().to_owned(), entry.idx()));
        }
        assert_eq!(entries.len(), CONCURRENT_ISSUANCES);
    });
}
