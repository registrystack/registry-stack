// SPDX-License-Identifier: Apache-2.0
//! Start the shipped binary and exercise its private listener and worker.

#[path = "support/machine.rs"]
mod machine;
use machine::{access, start};
use registry_flow::{Admission, Status};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_BODY, READY_PATH};
use registry_platform_oidc::call_context::{access_token_hash, TXN_TOKEN_HEADER};
use registry_platform_testing::{access_token_test_key, sign_compact_jwt_with_key, ReservedPort};
use serde_json::{json, Value};
use sqlx::{postgres::PgSslMode, Connection, PgConnection};
use std::os::unix::fs::PermissionsExt;
use std::{
    fs::File,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

async fn probe(client: &reqwest::Client, root: &str, path: &str, body: &str, development: bool) {
    let response = client.get(format!("{root}{path}")).send().await.unwrap();
    assert_eq!(response.status(), 200, "{path}");
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.headers().contains_key("registry-posture"),
        development
    );
    assert_eq!(response.text().await.unwrap(), body);
}

async fn unavailable(client: &reqwest::Client, root: &str, development: bool) {
    let response = client
        .get(format!("{root}{READY_PATH}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let problem = response.json::<Value>().await.unwrap();
    assert_eq!(
        problem["code"],
        registry_flow::Error::Unavailable.to_string()
    );
    probe(client, root, HEALTH_PATH, HEALTH_BODY, development).await;
}

async fn fixture_connection(url: &str, ca: Option<&str>) -> PgConnection {
    let options = url.parse::<sqlx::postgres::PgConnectOptions>().unwrap();
    let options = match ca {
        Some(path) => options.ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(path),
        None => options.ssl_mode(PgSslMode::Disable),
    };
    PgConnection::connect_with(&options).await.unwrap()
}

#[tokio::test]
async fn standalone_quote_via_machine_http_after_restart() {
    registry_platform_crypto::tls::install_default_provider().unwrap();
    // Finish each activation before starting another on this test's ledger.
    // Keep the optional database restore on the original quote case.
    run_quote(true, None, None).await;
    let restore = std::env::var("FLOW_TEST_RESTORE_URL").ok();
    run_quote(false, None, restore.as_deref()).await;
}

#[tokio::test]
#[ignore = "fresh split-role FLOW_TEST_DATABASE_URL, FLOW_TEST_MIGRATION_URL and FLOW_TEST_RESTORE_URL"]
async fn production_quote_serves_and_recovers_without_migration_authority() {
    let restore = std::env::var("FLOW_TEST_RESTORE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .expect("FLOW_TEST_RESTORE_URL is required for the production recovery test");
    registry_platform_crypto::tls::install_default_provider().unwrap();
    let migration = std::env::var("FLOW_TEST_MIGRATION_URL").unwrap();
    run_quote(true, Some(&migration), Some(&restore)).await;
}

/// Start and read a case through the page client loaded from the runtime file.
async fn page_calls(
    client: &reqwest::Client,
    root: &str,
    key: &PrivateJwk,
    session: &PrivateJwk,
    input: &Value,
) {
    let call = |request: reqwest::RequestBuilder, roles: &[&str]| {
        let bearer = machine::access_with(
            key,
            "flow:start flow:read-own",
            json!({"client_id":"flow-pages","sub":"flow-pages"}),
        );
        let now = chrono::Utc::now().timestamp();
        let proof = sign_compact_jwt_with_key(
            session,
            "txntoken+jwt",
            session.kid.as_deref().unwrap(),
            json!({
                "txn":uuid::Uuid::new_v4(),"jti":uuid::Uuid::new_v4(),"sub":"person-1",
                "aud":"https://permits.example","iat":now,"exp":now+60,"ath":access_token_hash(&bearer),
                "tctx":{"audience":"registry-flow"},
                "rctx":{"callerKind":"person","via":"page","signIn":"staff","signInExternal":false,
                    "signInIssuer":"https://issuer.example/people",
                    "productIssuer":"https://issuer.example/people","personRoles":roles}
            }),
        );
        request
            .bearer_auth(bearer)
            .header(TXN_TOKEN_HEADER, proof)
            .send()
    };
    let start = || {
        client
            .post(format!("{root}/v1/flows/quote/runs"))
            .header("Idempotency-Key", "page-quote")
            .json(input)
    };
    let refused = call(start(), &[]).await.unwrap();
    assert_eq!(refused.status(), 403);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["code"],
        "flow.start.role-required"
    );
    let started = call(start(), &["officer"]).await.unwrap();
    assert_eq!(started.status(), 202);
    let admission = started.json::<Admission>().await.unwrap();
    let list = call(client.get(format!("{root}/v1/runs")), &[])
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let list = list.json::<Value>().await.unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["run"], json!(admission.run));
    let case = call(client.get(format!("{root}{}", admission.status_link)), &[])
        .await
        .unwrap();
    assert_eq!(case.status(), 200);
    assert_eq!(
        case.json::<Value>().await.unwrap()["run"],
        json!(admission.run)
    );
}

async fn run_quote(versioned: bool, migration: Option<&str>, restore: Option<&str>) {
    let database =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated PostgreSQL 17 database");
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let mut source = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
    if versioned {
        let mut files = source.sources().clone();
        let flow = std::str::from_utf8(&files["flow.yaml"]).unwrap();
        assert_eq!(flow.matches("callers: {").count(), 1);
        let flow = flow.replace("callers: {", "callers: {page: {roles: [officer]}, ")
            + "\ncapabilityVersion: 2\n";
        files.insert("flow.yaml".into(), flow.into_bytes());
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
    std::fs::write(&service, "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  counter-intake:\n    actorKind: service\n    accessProfiles: {flow: [intake]}\n  officer: {actorKind: human, accessProfiles: {flow: [intake]}}\n").unwrap();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let port = ReservedPort::new();
    let path = dir.path().join("runtime.yaml");
    let mut config = json!({
        "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{}},
        "database":{"runtimeUrlRef":"secret:env/DATABASE","migrationUrlRef":"secret:env/DATABASE","transport":"loopback-plaintext"},
        "databaseId":"quote-demo","institution":"town","package":{"root":pkg,"expectedDigest":digest},
        "service":service, "listener":{"bind":port.address().to_string(),"tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:env/JWKS"}},
        "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own","result":"read-result","operator":"read-all"}}},
        "audit":{"hashKeyRef":"secret:env/AUDIT_KEY"},"auditFile":dir.path().join("audit.jsonl"),
        "sweepSeconds":1,"maximumDelaySeconds":10,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    });
    if versioned {
        config["authentication"]["clientActorKinds"] = json!({"counter":"service"});
    }
    let ca = std::env::var("FLOW_TEST_CA").ok();
    if migration.is_some() {
        config["listener"]["tlsTermination"] = json!("operator-controlled-upstream");
        config["database"]["migrationUrlRef"] = json!("secret:env/MIGRATION");
    }
    if ca.is_some() {
        config["database"]["transport"] = json!("verified-tls");
        config["database"]["caBundleRef"] = json!("secret:env/CA");
    }
    std::fs::write(&path, config.to_string()).unwrap();
    let command = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
        c.env_remove("REGISTRY_STACK_POSTURE")
            .env_remove("MIGRATION")
            .env_remove("FLOW_TEST_MIGRATION_URL")
            .env_remove("FLOW_TEST_PG_CONTAINER")
            .env_remove("FLOW_TEST_RESTORE_URL");
        if migration.is_none() {
            c.args(["--posture", "development"]);
        }
        c.arg("--runtime")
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
        let mut cmd = command();
        if let Some(url) = migration.filter(|_| matches!(args[0], "migrate" | "apply")) {
            cmd.env("MIGRATION", url);
        }
        let out = cmd.args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    if migration.is_some() {
        assert_eq!(run(&["capabilities"])["posture"], "production");
        for refused in [
            None,
            Some(database.as_str()),
            Some("postgres://unused@192.0.2.1/other"),
        ] {
            let mut cmd = command();
            if let Some(url) = refused {
                cmd.env("MIGRATION", url);
            }
            let output = cmd.arg("migrate").output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            let reason: Value = serde_json::from_slice(&output.stderr).unwrap();
            assert!(reason["code"].is_string());
            assert!(!reason.to_string().contains("unused"));
        }
    }
    run(&["migrate"]);
    let plan = run(&["plan"]);
    let warnings = versioned.then(|| {
        json!([
            "Nobody can start \"quote\" from a page yet. Add the client of flow-page-calls.yaml to the runtime file."
        ])
    });
    assert_eq!(plan.get("warnings"), warnings.as_ref());
    assert_eq!(plan["inventory"]["open"], json!([]));
    assert_eq!(plan["retention"], config["retention"]);
    assert_eq!(plan["admissionKeyRetention"], "indefinite");
    assert_eq!(plan["exclusiveTargets"], json!([]));
    let undeclared = &plan["undeclaredCallers"];
    if versioned {
        assert!(undeclared.is_null());
    } else {
        assert_eq!(undeclared["clients"], json!(["counter"]));
    }
    assert_eq!(plan["exclusiveScope"], "one-ledger");
    let session = access_token_test_key(jsonwebtoken::Algorithm::ES256);
    let plan = if versioned {
        // With the client of Session a person can start the flow from a page.
        let mounted = dir.path().join("mounted");
        std::fs::create_dir(&mounted).unwrap();
        std::fs::set_permissions(&mounted, std::fs::Permissions::from_mode(0o700)).unwrap();
        let keys = json!({"keys":[session.public()]}).to_string();
        std::fs::write(mounted.join("session-call-context.jwks.json"), keys).unwrap();
        let mut pages = config.clone();
        pages["secretProviders"]["file"] = json!({"root":mounted});
        pages["authentication"]["callContext"] = json!({"trustDomain":"https://permits.example",
            "jwksSource":{"type":"static","documentRef":"secret:file/session-call-context.jwks.json"}});
        pages["authentication"]["clientActorKinds"]["flow-pages"] = json!("service");
        pages["clients"]["flow-pages"] = json!({"pageCalls":true,
            "scopes":{"flow:start":"start","flow:read-own":"read-own","flow:read-result":"read-result"}});
        std::fs::write(&path, pages.to_string()).unwrap();
        let pages_plan = run(&["plan"]);
        assert_eq!(pages_plan["warnings"], Value::Null);
        pages_plan
    } else {
        plan
    };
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
    let activated = run(&[
        "apply",
        "--approved-plan",
        plan["planDigest"].as_str().unwrap(),
        "--operator",
        "clerk",
    ]);
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let root = port.origin();
    let capability = format!("{root}/v1/capabilities");
    let startup = dir.path().join("startup.jsonl");
    let mut serve = command();
    serve.stderr(File::create(&startup).unwrap());
    let service = start(serve, &capability, &client).await;
    let log = std::fs::read_to_string(startup).unwrap();
    let declaration: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(declaration["fields"]["message"], "posture declared");
    assert_eq!(declaration["fields"]["posture"], plan["posture"]);
    probe(
        &client,
        &root,
        HEALTH_PATH,
        HEALTH_BODY,
        migration.is_none(),
    )
    .await;
    probe(&client, &root, READY_PATH, READY_BODY, migration.is_none()).await;
    assert_eq!(
        client
            .get(format!("{root}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // The test owns this empty ledger and the operator's audit destination.
    // Neither an unavailable journal nor a blocked ledger should kill liveness.
    if let Some(owner) = migration {
        let audit = dir.path().join("audit.jsonl");
        let moved = dir.path().join("moved.jsonl");
        std::fs::rename(&audit, &moved).unwrap();
        unavailable(&client, &root, false).await;
        std::fs::rename(&moved, &audit).unwrap();
        probe(&client, &root, READY_PATH, READY_BODY, false).await;
        let mut admin = fixture_connection(owner, ca.as_deref()).await;
        let mut lock = admin.begin().await.unwrap();
        sqlx::query("LOCK TABLE registry_flow.flow_packages IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock)
            .await
            .unwrap();
        unavailable(&client, &root, false).await;
        lock.rollback().await.unwrap();
        probe(&client, &root, READY_PATH, READY_BODY, false).await;
    }
    let response = client.get(&capability).send().await.unwrap();
    assert_eq!(
        response.headers().contains_key("registry-posture"),
        migration.is_none()
    );
    for (claims, code) in [
        (json!({"iss":"https://other.example/flow"}), 401),
        (json!({"aud":"another"}), 401),
        (json!({"client_id":"not-approved"}), 401),
        (json!({"registry_actor_kind":"human"}), 403),
        (json!({"registry_actor_kind":"agent"}), 403),
        // Without the claim, only the operator can say that it is a service.
        (
            json!({"registry_actor_kind":null}),
            if versioned { 200 } else { 403 },
        ),
        // This is no claim that Flow knows, so it says nothing.
        (
            json!({"registry_actor_kind":null,"actor_kind":"service"}),
            if versioned { 200 } else { 403 },
        ),
        (json!({"scope":"unassigned"}), 403),
        (
            json!({(registry_platform_oidc::POSTURE_CLAIM): "development"}),
            if migration.is_some() { 401 } else { 200 },
        ),
    ] {
        let response = client
            .get(&capability)
            .bearer_auth(machine::access_with(&key, "operator", claims.clone()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), code, "{claims}");
    }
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
        if migration.is_some() {
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
        } else {
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer
        },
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
    if versioned {
        page_calls(&client, &root, &key, &session, &level).await;
    }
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
    for (input, field) in [
        (json!({"level":"private-value"}), json!("/level")),
        (
            json!({"level":3,"private-name":"private-value"}),
            Value::Null,
        ),
    ] {
        let response = request("start", input).await.unwrap();
        assert_eq!(response.status(), 422);
        let problem = response.json::<Value>().await.unwrap();
        assert_eq!(problem["code"], "flow.request.invalid");
        assert_eq!(problem["fieldPath"], field);
        assert!(!problem.to_string().contains("private"), "{problem}");
    }
    let refused = request("read", json!({"level":"3"})).await.unwrap();
    assert_eq!(refused.status(), 403);
    assert!(refused
        .json::<Value>()
        .await
        .unwrap()
        .get("fieldPath")
        .is_none());
    let response = request("start", level.clone()).await.unwrap();
    assert_eq!(response.status(), 202);
    let admission = response.json::<Admission>().await.unwrap();
    // Abrupt termination immediately after the HTTP ack. No graceful drain.
    drop(service);
    let mut inspect = fixture_connection(&database, ca.as_deref()).await;
    let saved: String = sqlx::query_scalar(
        "SELECT producer::text FROM registry_flow.flow_runs WHERE run_id=$1::text::uuid",
    )
    .bind(admission.run.to_string())
    .fetch_one(&mut inspect)
    .await
    .unwrap();
    inspect.close().await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&saved).unwrap(),
        json!({"kind":"machine","caller":{"issuer":"https://issuer.example/flow","subject":"counter"}})
    );
    let mut resume = command();
    if let Some(target) = restore {
        // Snapshot both schemas together after the old process has stopped.
        // Restore with the same owner, preserving grants without SQL repair.
        let dump = dir.path().join("snapshot.dump");
        let (source, destination) = snapshot_logins(&database, migration, target, ca.is_some());
        let container = std::env::var_os("FLOW_TEST_PG_CONTAINER").filter(|_| migration.is_some());
        let pg = |tool: &str, config: &tokio_postgres::Config| {
            let mut port = config.get_ports().first().copied().unwrap_or(5432);
            let mut action = if let Some(id) = &container {
                // Only the disposable CI server uses this path. Its published
                // port belongs to the host. Inside it, use the local listener.
                assert!(ca.is_none(), "Use local PostgreSQL tools for verified TLS");
                assert!(id.len() == 64 && id.as_encoded_bytes().iter().all(u8::is_ascii_hexdigit));
                port = 5432;
                let mut docker = Command::new("docker");
                docker.args(["exec", "-i"]);
                for name in ["PGHOST", "PGPORT", "PGUSER", "PGPASSWORD"] {
                    docker.args(["--env", name]);
                }
                docker.arg(id).arg(tool);
                docker
            } else {
                let mut local = Command::new(tool);
                local
                    .env_clear()
                    .env("PATH", std::env::var_os("PATH").unwrap());
                local
            };
            action
                .env_remove("PGPASSWORD")
                .env("PGHOST", "127.0.0.1")
                .env("PGPORT", port.to_string())
                .env("PGUSER", config.get_user().unwrap())
                .args(["--dbname", config.get_dbname().unwrap()]);
            if let Some(pw) = config.get_password() {
                action.env("PGPASSWORD", std::str::from_utf8(pw).unwrap());
            }
            if let Some(path) = &ca {
                action
                    .env("PGSSLMODE", "verify-full")
                    .env("PGSSLROOTCERT", path);
            }
            action
        };
        let status = pg("pg_dump", &source)
            .args(["--format=custom", "--no-owner"])
            .stdin(Stdio::null())
            .stdout(File::create(&dump).unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        let status = pg("pg_restore", &destination)
            .args(["--single-transaction", "--no-owner", "--exit-on-error"])
            .stdin(File::open(&dump).unwrap())
            .status()
            .unwrap();
        assert!(status.success());
        resume.env("DATABASE", target);
        let out = command()
            .env("DATABASE", target)
            .arg("plan")
            .output()
            .unwrap();
        assert!(out.status.success(), "restored serving login cannot plan");
        let restored: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(restored["inventory"]["ledger"], plan["inventory"]["ledger"]);
        assert_eq!(restored["inventory"]["active"], activated["activation"]);
    }
    let _resumed = start(resume, &capability, &client).await;
    probe(&client, &root, READY_PATH, READY_BODY, migration.is_none()).await;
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

#[test]
fn restore_keeps_the_owner_and_verified_endpoint() {
    let (dump, restore) = snapshot_logins(
        "postgres://worker@127.0.0.1:5533/office?sslmode=verify-full",
        Some("postgres://owner@127.0.0.1:5533/office?sslmode=verify-full"),
        "postgres://worker@127.0.0.1:5533/recovered?sslmode=verify-full",
        true,
    );
    assert_eq!(dump.get_dbname(), Some("office"));
    assert_eq!(restore.get_dbname(), Some("recovered"));
    for login in [dump, restore] {
        assert_eq!(login.get_user(), Some("owner"));
        assert_eq!(login.get_ports(), &[5533]);
    }
}

// Build pg_restore's connection from the authenticated owner DSN and only
// the second database name. Never put a credential-bearing URL in argv.
fn snapshot_logins(
    runtime: &str,
    migration: Option<&str>,
    restore: &str,
    verified_tls: bool,
) -> (tokio_postgres::Config, tokio_postgres::Config) {
    let parse = |dsn: &str| {
        let url = url::Url::parse(dsn).unwrap();
        assert!(matches!(url.scheme(), "postgres" | "postgresql"));
        assert!(url.host_str() == Some("127.0.0.1") && url.fragment().is_none());
        assert!(matches!(
            (verified_tls, url.query()),
            (_, None)
                | (false, Some("sslmode=disable"))
                | (true, Some("sslmode=require" | "sslmode=verify-full"))
        ));
        let name = url.path().strip_prefix('/').unwrap();
        assert!(
            !name.is_empty()
                && name.len() <= 63
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        );
        let cfg = registry_platform_postgres::parse_database_url(dsn, verified_tls).unwrap();
        assert!(cfg.get_dbname() == Some(name) && cfg.get_user().is_some());
        cfg
    };
    let source = parse(runtime);
    let target = parse(restore);
    assert!(source.get_dbname() != target.get_dbname());
    let Some(owner) = migration else {
        return (source, target);
    };
    let owner = parse(owner);
    let port = |c: &tokio_postgres::Config| c.get_ports().first().copied().unwrap_or(5432);
    assert!(source.get_user() == target.get_user() && owner.get_user() != source.get_user());
    assert!(port(&source) == port(&target) && port(&owner) == port(&source));
    assert!(source.get_dbname() == owner.get_dbname());
    let mut destination = owner.clone();
    destination.dbname(target.get_dbname().unwrap());
    (owner, destination)
}
