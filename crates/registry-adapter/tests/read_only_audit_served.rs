// SPDX-License-Identifier: Apache-2.0

//! A deployment that serves only reads keeps no state: it starts with no
//! `database` block and audits each exchange through the platform audit
//! writer, a `request` entry before the source is called and a `response`
//! entry with the outcome. An audit destination that cannot be written
//! refuses the call before any source I/O. A deployment that serves a write
//! without a `database` block is refused at startup. None of these needs
//! PostgreSQL.

#[allow(dead_code)]
#[path = "support/served/mod.rs"]
mod served_harness;

use serde_json::{json, Value};
use served_harness::upstream::{Response, UpstreamDouble};
use served_harness::{Served, SUBJECT};
use std::path::{Path, PathBuf};
use std::time::Duration;

const RETRIEVE: &str =
    "/govstack/registries/v1/collections/birth-registrations/records/EVT-SYNTHETIC-001";
const SOURCE_CANARY: &str = "SOURCE-UNRELATED-CANARY";

fn opencrvs_project() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/opencrvs-consultation")
}

fn opencrvs_pack() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/packs/opencrvs-events/pack.yaml")
}

fn oauth(upstream: &UpstreamDouble) -> String {
    format!(
        r#"      type: oauth2-client-credentials
      tokenEndpoint: {}
      clientIdRef: secret:env/TEST_UPSTREAM_USERNAME
      clientSecretRef: secret:env/TEST_UPSTREAM_PASSWORD
      scope: recordsearch
      credentialPlacement: form-body
      maximumCacheSeconds: 300
      assumedLifetimeSeconds: 600
"#,
        upstream.url("/oauth/token")
    )
}

fn source_answer() -> Vec<Response> {
    let source = json!({
        "total": 1,
        "results": [{
            "id": "00000000-0000-4000-8000-000000000001",
            "trackingId": "EVT-SYNTHETIC-001",
            "type": "birth",
            "status": "REGISTERED",
            "dateOfEvent": "2015-04-01",
            "declaration": {"unrelated.field": SOURCE_CANARY}
        }]
    });
    vec![
        Response::json(
            200,
            r#"{"access_token":"synthetic-opencrvs-token","token_type":"Bearer","expires_in":300}"#,
        ),
        Response::json(200, &source.to_string()),
    ]
}

#[tokio::test]
async fn a_read_only_project_answers_without_a_database_and_pairs_its_audit_entries() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(source_answer());
    let served = Served::start_without_database(
        &upstream.url(""),
        &opencrvs_project(),
        &opencrvs_pack(),
        "events",
        &oauth(&upstream),
    )
    .await;
    assert!(served.database.is_empty(), "no database was configured");
    let token = served.token("records.read");

    let (status, _, retrieved) = served.get(RETRIEVE, Some(&token));
    assert_eq!(status, 200, "{retrieved}\n{}", served.stderr_text());
    assert_eq!(retrieved["recordId"], "EVT-SYNTHETIC-001");

    let entries = served.audit_entries();
    assert_eq!(
        entries.len(),
        2,
        "one request and one response: {entries:#?}"
    );
    let (request, response) = (&entries[0], &entries[1]);
    assert_eq!(request["phase"], "request");
    assert_eq!(response["phase"], "response");
    assert_eq!(request["correlation"], response["correlation"]);
    assert_eq!(request["schema"], "adapter-audit/v1");
    assert_eq!(request["posture"], "production");
    assert_eq!(request["record"]["events"][0]["kind"], "exchangeCreated");
    assert_eq!(
        request["record"]["operation"],
        response["record"]["operation"]
    );
    assert_eq!(response["record"]["outcome"], "completed");

    // The response entry carries what an auditor reads per exchange: the
    // send with its endpoint, method, path template, status, duration, size
    // and digest, and the terminal event.
    let kinds: Vec<&str> = response["record"]["events"]
        .as_array()
        .expect("the response events")
        .iter()
        .map(|event| event["kind"].as_str().expect("a kind"))
        .collect();
    assert!(kinds.contains(&"exchangeSending"), "{kinds:?}");
    assert!(kinds.contains(&"exchangeSent"), "{kinds:?}");
    assert_eq!(kinds.last(), Some(&"exchangeCompleted"), "{kinds:?}");
    let event = |kind: &str| {
        response["record"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["kind"] == kind)
            .cloned()
            .unwrap_or_else(|| panic!("a {kind} event"))
    };
    let sending = event("exchangeSending");
    assert_eq!(sending["detail"]["endpoint"], "events", "{sending}");
    assert!(sending["detail"].get("method").is_some(), "{sending}");
    let sent = event("exchangeSent");
    assert_eq!(sent["detail"]["status"], 200, "{sent}");
    assert!(sent["detail"].get("durationMs").is_some(), "{sent}");
    assert!(
        sent.get("at").is_some(),
        "every event carries its instant: {sent}"
    );

    // The caller is a keyed reference, and no value reaches the journal.
    let caller = request["record"]["callerRef"].as_str().expect("a caller");
    assert!(caller.starts_with("hmac-sha256:"), "{caller}");
    let text = served.journal_text().await;
    for value in [
        SUBJECT,
        SOURCE_CANARY,
        "EVT-SYNTHETIC-001",
        "synthetic-opencrvs-token",
        &token,
    ] {
        assert!(
            !text.contains(value),
            "the audit journal holds {value}: {text}"
        );
    }
}

#[tokio::test]
async fn an_unwritable_audit_destination_refuses_the_call_before_any_source_io() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(source_answer());
    let served = Served::start_without_database_auditing_to_closed_stdout(
        &upstream.url(""),
        &opencrvs_project(),
        &opencrvs_pack(),
        "events",
        &oauth(&upstream),
    )
    .await;
    let token = served.token("records.read");

    let (status, _, body) = served.get(RETRIEVE, Some(&token));
    assert_eq!(status, 500, "{body}\n{}", served.stderr_text());
    assert!(
        upstream.requests().is_empty(),
        "no token request and no source read: {:?}",
        upstream.requests()
    );
    let (status, _, _) = served.get(RETRIEVE, Some(&token));
    assert_eq!(status, 500, "the stopped writer refuses every later call");
    assert!(upstream.requests().is_empty());
    let (status, _, ready) = served.get(registry_platform_httputil::probe::READY_PATH, None);
    assert_eq!(status, 503, "{ready}");
}

#[tokio::test]
async fn a_project_that_serves_a_write_without_a_database_is_refused_at_startup() {
    let upstream = UpstreamDouble::start();
    let stderr =
        Served::refusal_without_database(&upstream.url(""), &Served::example_project()).await;
    // The refusal is the one `adapterctl check` reports for the same files.
    assert!(
        stderr.contains(registry_adapter_core::DatabaseRequired::ServedWrite.message()),
        "the refusal names the missing database and why: {stderr}"
    );
    assert!(upstream.requests().is_empty());
}

/// A project that serves only reads never uses a `database` block it
/// declares: startup neither connects nor migrates, and readiness does not
/// depend on it. The block here names a port nothing listens on.
#[tokio::test]
async fn a_read_only_project_ignores_a_declared_database_it_does_not_need() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(source_answer());
    let served = Served::start_read_only_declaring_database(
        &upstream.url(""),
        &opencrvs_project(),
        &opencrvs_pack(),
        "events",
        &oauth(&upstream),
        "postgresql://adapter@127.0.0.1:1/unreachable?connect_timeout=1",
    )
    .await;
    let (status, _, ready) = served.get(registry_platform_httputil::probe::READY_PATH, None);
    assert_eq!(status, 200, "{ready}\n{}", served.stderr_text());
    assert_eq!(ready["status"], "ready", "{ready}");

    let token = served.token("records.read");
    let (status, _, retrieved) = served.get(RETRIEVE, Some(&token));
    assert_eq!(status, 200, "{retrieved}\n{}", served.stderr_text());
    assert_eq!(retrieved["recordId"], "EVT-SYNTHETIC-001");
    assert_eq!(served.audit_entries().len(), 2, "the exchange is audited");

    let (status, _, ready) = served.get(registry_platform_httputil::probe::READY_PATH, None);
    assert_eq!(status, 200, "readiness still ignores the database: {ready}");
}

/// A host that owns shutdown stops the record facade through the future it
/// passed, and the listener's address is free again once the call returns. The
/// seam takes no payment configuration, so no payment route answers.
#[tokio::test]
async fn a_host_owned_shutdown_returns_cleanly_and_releases_the_listener() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let write = |name: &str, text: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let key = registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256);
    write(
        "jwks",
        &registry_platform_testing::jwks_from_private_jwk(&key).to_string(),
    );
    write("audit-key", served_harness::AUDIT_KEY);
    write("client-id", served_harness::USERNAME);
    write("client-secret", served_harness::PASSWORD);
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let runtime = write(
        "runtime.yaml",
        &json!({
            "apiVersion": registry_adapter_core::ADAPTER_RUNTIME_API_VERSION,
            "kind": registry_adapter_core::ADAPTER_RUNTIME_KIND,
            "id": "host-owned-shutdown",
            "secretProviders": {"file": {"root": directory.path()}},
            "endpoints": [{
                "endpoint": "events",
                "baseUrl": "http://127.0.0.1:9",
                "credential": {
                    "type": "oauth2-client-credentials",
                    "tokenEndpoint": "http://127.0.0.1:9/oauth/token",
                    "clientIdRef": "secret:file/client-id",
                    "clientSecretRef": "secret:file/client-secret",
                    "scope": "recordsearch",
                    "credentialPlacement": "form-body",
                    "maximumCacheSeconds": 300,
                    "assumedLifetimeSeconds": 600,
                },
            }],
            "listener": {"bind": address.to_string()},
            "oidc": {"issuers": {"primary": {
                "issuer": served_harness::ISSUER,
                "audience": served_harness::AUDIENCE,
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
                "allowedClients": ["synthetic-client"],
            }}},
            "allowedPrivateCidrs": ["192.168.0.0/16"],
            "audit": {
                "hashKeyRef": "secret:file/audit-key",
                "path": directory.path().join("audit.jsonl"),
            },
        })
        .to_string(),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let service = tokio::spawn(async move {
        registry_adapter::serve::serve_from_path_until(
            &opencrvs_project(),
            None,
            Some(&opencrvs_pack()),
            &runtime,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
            async {
                stopped.await.ok();
            },
        )
        .await
    });
    let client = registry_platform_httputil::reqwest_client();
    let health = format!(
        "http://{address}{}",
        registry_platform_httputil::probe::HEALTH_PATH
    );
    let answered = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if service.is_finished() {
                break None;
            }
            if let Ok(response) = client.get(&health).send().await {
                break Some(response.status().as_u16());
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the facade answers on its listener");
    if answered.is_none() {
        panic!("the facade stopped before serving: {:?}", service.await);
    }
    assert_eq!(answered, Some(200));
    let payment = client
        .get(format!("http://{address}/v1/payments/test/collections"))
        .send()
        .await
        .unwrap();
    assert_eq!(payment.status().as_u16(), 404);

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), service)
        .await
        .expect("the facade returns after its shutdown future resolves")
        .expect("the facade task joins")
        .expect("a requested stop is not a failure");
    std::net::TcpListener::bind(address).expect("the listener address is free again");
}

#[test]
fn the_audit_reader_flattens_events() {
    let directory = tempfile::tempdir().expect("scratch");
    let path = directory.path().join("audit.jsonl");
    std::fs::write(
        &path,
        format!(
            "{}\n{}\n",
            json!({"phase": "request", "record": {"events": [{"kind": "exchangeCreated"}]}}),
            json!({"phase": "response", "record": {"events": [{"kind": "exchangeCompleted"}]}})
        ),
    )
    .expect("write");
    let entries: Vec<Value> = served_harness::audit_entries(&path);
    assert_eq!(entries.len(), 2);
}
