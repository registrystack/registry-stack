// SPDX-License-Identifier: Apache-2.0
//! Start the shipped binary and exercise its private listener and worker.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64, Engine};
use registry_flow::{Admission, Status};
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn access(key: &PrivateJwk, scope: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let part = |v: Value| BASE64.encode(v.to_string());
    let header = part(json!({"alg":"ES256","typ":"at+jwt","kid":key.kid}));
    let claims = part(
        json!({"iss":"https://issuer.example/flow","aud":"registry-flow","sub":"counter",
        "client_id":"counter","scope":scope,"iat":now,"exp":now+120,"jti":uuid::Uuid::new_v4(),"actor_kind":"service"}),
    );
    let input = format!("{header}.{claims}");
    let signature = BASE64.encode(sign(input.as_bytes(), key).unwrap());
    format!("{input}.{signature}")
}
struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn start(mut cmd: Command, url: &str, client: &Client) -> Service {
    let mut child = Service(cmd.arg("serve").stdout(Stdio::null()).spawn().unwrap());
    let now = Instant::now();
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "Flow exited during startup"
        );
        if let Ok(resp) = client.get(url).send().await {
            assert_eq!(resp.status(), 401);
            return child;
        }
        assert!(now.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn standalone_quote_via_machine_http_after_restart() {
    registry_platform_crypto::tls::install_default_provider().unwrap();
    // Finish each activation before starting another on this test's ledger.
    // Keep the optional database restore on the original quote case.
    run_quote(true).await;
    run_quote(false).await;
}

async fn run_quote(versioned: bool) {
    let database =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated PostgreSQL 17 database");
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let mut source = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
    if versioned {
        let mut files = source.sources().clone();
        files
            .get_mut("flow.yaml")
            .unwrap()
            .extend_from_slice(b"\ncapabilityVersion: 2\n");
        let schema = "contracts/requests/quote.schema.json";
        let mut contract: Value = serde_json::from_slice(&files[schema]).unwrap();
        for field in ["application", "name", "recipient", "contact"] {
            contract["properties"][field] = json!({"type":"string","maxLength":80});
        }
        files.insert(schema.to_owned(), serde_json::to_vec(&contract).unwrap());
        source = registry_flow_core::load_sources(files).unwrap();
    }
    let digest = source.build(&pkg).unwrap();
    let service = dir.path().join("service.yaml");
    std::fs::write(&service, "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  counter-intake:\n    actorKind: service\n    accessProfiles: {flow: [intake]}\n").unwrap();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let path = dir.path().join("runtime.yaml");
    let mut config = json!({
        "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{}},
        "database":{"runtimeUrlRef":"secret:env/DATABASE","migrationUrlRef":"secret:env/DATABASE","transport":"loopback-plaintext"},
        "databaseId":"quote-demo","institution":"town","package":{"root":pkg,"expectedDigest":digest},
        "service":service, "listener":{"bind":address.to_string(),"tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:env/JWKS"}},
        "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own","result":"read-result","operator":"read-all"}}},
        "audit":{"hashKeyRef":"secret:env/AUDIT_KEY"},"auditFile":dir.path().join("audit.jsonl"),
        "sweepSeconds":1,"maximumDelaySeconds":10,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    });
    let ca = std::env::var("FLOW_TEST_CA").ok();
    if ca.is_some() {
        config["database"]["transport"] = json!("verified-tls");
        config["database"]["caBundleRef"] = json!("secret:env/CA");
    }
    std::fs::write(&path, config.to_string()).unwrap();
    let command = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
        c.args(["--posture", "development", "--runtime"])
            .arg(&path)
            .env("DATABASE", &database)
            .env("JWKS", json!({"keys":[key.public()]}).to_string())
            .env("AUDIT_KEY", "synthetic-test-audit-key-for-quote-only");
        if let Some(p) = &ca {
            c.env("CA", std::fs::read_to_string(p).unwrap());
        }
        c
    };
    let run = |args: &[&str]| {
        let out = command().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    run(&["migrate"]);
    let plan = run(&["plan"]);
    assert_eq!(plan["inventory"]["open"], json!([]));
    assert_eq!(plan["retention"], config["retention"]);
    assert_eq!(plan["admissionKeyRetention"], "indefinite");
    assert_eq!(plan["exclusiveTargets"], json!([]));
    assert_eq!(plan["exclusiveScope"], "one-ledger");
    assert!(!command()
        .args([
            "apply",
            "--approved-plan",
            "different",
            "--operator",
            "clerk"
        ])
        .output()
        .unwrap()
        .status
        .success());
    run(&[
        "apply",
        "--approved-plan",
        plan["planDigest"].as_str().unwrap(),
        "--operator",
        "clerk",
    ]);
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let root = format!("http://{address}");
    let capability = format!("{root}/v1/capabilities");
    let service = start(command(), &capability, &client).await;
    let request = |scope: &str, input: Value| {
        client
            .post(format!("{root}/v1/flows/quote/runs"))
            .bearer_auth(access(&key, scope))
            .header(
                "Idempotency-Key",
                if versioned {
                    "quote-v2"
                } else {
                    "quote-example"
                },
            )
            .json(&input)
            .send()
    };
    let caller = registry_flow::client::FlowClient::new(
        root.parse().unwrap(),
        registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
    )
    .unwrap();
    let forbidden =
        registry_platform_httputil::client::BearerToken::new(access(&key, "read")).unwrap();
    assert!(matches!(
        caller
            .start(&forbidden, "quote", "forbidden", &json!({}))
            .await,
        Err(registry_flow::Error::Denied)
    ));
    let level = if versioned {
        // These ordinary request fields do not select a legacy document owner.
        json!({"level":3,"application":"quote","name":"Example","recipient":"office","contact":"front desk"})
    } else {
        json!({"level":3})
    };
    assert_eq!(request("read", level.clone()).await.unwrap().status(), 403);
    for (header, expected) in [
        ("bad key", "idempotency.key-invalid"),
        ("valid,;key", "flow.request.malformed"),
    ] {
        let response = client
            .post(format!("{root}/v1/flows/quote/runs"))
            .bearer_auth(access(&key, "start"))
            .header("Idempotency-Key", header)
            .body("{")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        let problem = response.json::<Value>().await.unwrap();
        assert_eq!(problem["code"], expected);
    }
    assert_eq!(
        request("start", json!({"level":"3"}))
            .await
            .unwrap()
            .status(),
        422
    );
    let response = request("start", level.clone()).await.unwrap();
    assert_eq!(response.status(), 202);
    let admission = response.json::<Admission>().await.unwrap();
    // Abrupt termination immediately after the HTTP ack. No graceful drain.
    drop(service);
    let (inspect, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    let saved = inspect
        .query_one(
            "SELECT producer FROM registry_flow.flow_runs WHERE run_id=$1",
            &[&admission.run],
        )
        .await
        .unwrap()
        .get::<_, Value>(0);
    assert_eq!(
        saved,
        json!({"kind":"machine","caller":{"issuer":"https://issuer.example/flow","subject":"counter"}})
    );
    let mut resume = command();
    if let Some(target) = std::env::var("FLOW_TEST_RESTORE_URL")
        .ok()
        .filter(|_| !versioned)
    {
        // Explicit, empty test database. Snapshot both schemas together
        // after the old process has stopped. No SQL repair in recovery.
        assert_ne!(target, database);
        let dump = dir.path().join("snapshot.dump");
        let pg = |tool: &str, dsn: &str| {
            let parsed = url::Url::parse(dsn).unwrap();
            assert_eq!(parsed.host_str(), Some("127.0.0.1"));
            let db = parsed.path().strip_prefix('/').unwrap();
            assert!(db.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
            let mut action = Command::new(tool);
            action
                .env("PGHOST", "127.0.0.1")
                .env("PGPORT", parsed.port().unwrap_or(5432).to_string())
                .env("PGUSER", parsed.username())
                .args(["--dbname", db]);
            if let Some(pw) = parsed.password() {
                action.env("PGPASSWORD", pw);
            }
            if let Some(path) = &ca {
                action
                    .env("PGSSLMODE", "verify-full")
                    .env("PGSSLROOTCERT", path);
            }
            action
        };
        let status = pg("pg_dump", &database)
            .args(["--format=custom", "--no-owner", "--file"])
            .arg(&dump)
            .status()
            .unwrap();
        assert!(status.success());
        let status = pg("pg_restore", &target)
            .args(["--single-transaction", "--no-owner", "--exit-on-error"])
            .arg(&dump)
            .status()
            .unwrap();
        assert!(status.success());
        resume.env("DATABASE", target);
    }
    let _resumed = start(resume, &capability, &client).await;
    let replay = request("start", level.clone())
        .await
        .unwrap()
        .json::<Admission>()
        .await
        .unwrap();
    assert_eq!(admission, replay);
    assert_eq!(
        request("start", json!({"level":2})).await.unwrap().status(),
        409
    );
    let concealed = client
        .get(format!("{root}{}", admission.status_link))
        .bearer_auth(access(&key, "read"))
        .send()
        .await
        .unwrap();
    assert!(concealed.json::<Status>().await.unwrap().output.is_none());
    let now = Instant::now();
    loop {
        let response = client
            .get(format!("{root}{}", admission.status_link))
            .bearer_auth(access(&key, "read result"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let status = response.json::<Status>().await.unwrap();
        if status.state == "completed" {
            assert_eq!(status.outcome.as_deref(), Some("quoted"));
            assert_eq!(status.output, Some(json!({"band":"higher"})));
            assert!(status.receipt.is_some());
            let token =
                registry_platform_httputil::client::BearerToken::new(access(&key, "read result"))
                    .unwrap();
            let confirmed = caller.status(&token, admission.run).await.unwrap();
            assert_eq!(confirmed.receipt, status.receipt);
            let cli = command()
                .arg("call")
                .args(["--token-ref", "secret:env/READ_TOKEN", "status"])
                .arg(admission.run.to_string())
                .env("READ_TOKEN", access(&key, "read result"))
                .output()
                .unwrap();
            assert!(
                cli.status.success(),
                "{}",
                String::from_utf8_lossy(&cli.stderr)
            );
            let report: Status = serde_json::from_slice(&cli.stdout).unwrap();
            assert_eq!(report.receipt, status.receipt);
            break;
        }
        assert!(now.elapsed() < Duration::from_secs(35), "{status:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
