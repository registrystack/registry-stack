// SPDX-License-Identifier: Apache-2.0
//! Session over its PostgreSQL store, against the disposable test server
//! `SESSION_TEST_DATABASE_URL` names: restarts, a database outage, failed
//! commits, and what one check costs.

#![cfg(feature = "postgres-test")]

mod support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use serde_json::{json, Value};
use sha2::Digest;
use support::{
    acting_for_json, assert_not_stored, audience_of, browser, external_kind, page, AuditSink,
    Harness, Options, Page, StoreSchema, CASEWORK_AUDIENCE, CITIZEN_CLIENT, FLOW_COOKIE,
    PERSON_AUDIENCE, SESSION_COOKIE, STAFF_CLIENT,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const PARTY: &str = "00000000-0000-4000-8000-0000000000a1";

/// A Session process serving the harness's runtime document, killed when
/// dropped, as a crash would end it.
struct Process {
    child: Child,
    log: std::path::PathBuf,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the `registry-session` binary on the document `harness` wrote,
/// once `harness` no longer listens, and waits until it is ready.
async fn process(harness: &Harness, name: &str) -> Process {
    let log = harness.directory.path().join(format!("{name}.log"));
    let child = Command::new(env!("CARGO_BIN_EXE_registry-session"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("REGISTRY_SESSION_LOG")
        .arg("--runtime-config")
        .arg(harness.runtime_path())
        .args(["--posture", "development"])
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(&log).expect("the process log"),
        ))
        .spawn()
        .expect("start Session");
    let process = Process { child, log };
    let http = browser();
    let ready = format!("{}/readyz", harness.check);
    let waited = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if http
                .get(&ready)
                .send()
                .await
                .is_ok_and(|reply| reply.status() == 200)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        waited.is_ok(),
        "{name} did not become ready: {}",
        std::fs::read_to_string(&process.log).unwrap_or_default()
    );
    process
}

async fn get(http: &reqwest::Client, url: String, cookie: &str) -> Page {
    page(
        http.get(url)
            .header("cookie", cookie)
            .send()
            .await
            .expect("answer"),
    )
    .await
}

/// `PUT` the party `party` of the BReg register for `cookie`.
async fn choose(http: &reqwest::Client, harness: &Harness, cookie: &str, party: &str) -> Page {
    page(
        http.put(format!("{}/session/acting-for", harness.public))
            .header("cookie", cookie)
            .header("origin", &harness.public)
            .header("content-type", "application/json")
            .body(acting_for_json(PERSON_AUDIENCE, party))
            .send()
            .await
            .expect("answer"),
    )
    .await
}

async fn clear(http: &reqwest::Client, harness: &Harness, cookie: &str) -> Page {
    page(
        http.delete(format!("{}/session/acting-for", harness.public))
            .header("cookie", cookie)
            .header("origin", &harness.public)
            .send()
            .await
            .expect("answer"),
    )
    .await
}

/// What the gateway's call to the check listener gets back for a page's call
/// to the `renew` function.
async fn function_call(harness: &Harness, cookie: &str) -> Page {
    page(
        harness
            .http
            .post(format!("{}/check/api/functions/renew", harness.check))
            .header("cookie", cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("answer"),
    )
    .await
}

/// The pass listener's swap of `pass` for a call to the permits product.
async fn swap(harness: &Harness, pass: &str) -> Page {
    let base = harness.pass.as_deref().expect("a pass listener");
    page(
        harness
            .http
            .get(format!("{base}/pass/products/permits/records"))
            .header("authorization", format!("Bearer {pass}"))
            .header("registry-function-authority", "caller")
            .header("registry-declaration-digest", "d".repeat(64))
            .send()
            .await
            .expect("answer"),
    )
    .await
}

fn bearer(page: &Page) -> &str {
    page.header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("a bearer")
}

/// The actions of every journal response entry, in order.
fn journaled(harness: &Harness) -> Vec<String> {
    std::fs::read_to_string(&harness.audit_path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a journal line"))
        .filter(|entry| entry["phase"] == "response")
        .filter_map(|entry| entry["record"]["action"].as_str().map(str::to_owned))
        .collect()
}

/// The status a door answered with, as the gateway reads it: the check and
/// pass listeners carry a 5xx in a header under a 424.
fn status_of(answer: &Page) -> u16 {
    match answer.header("registry-session-status") {
        Some(status) if answer.status.as_u16() == 424 => status.parse().expect("a status"),
        _ => answer.status.as_u16(),
    }
}

fn unavailable(answer: &Page, door: &str) {
    assert_eq!(status_of(answer), 503, "{door}");
    assert_eq!(answer.json()["code"], "session.unavailable", "{door}");
    assert_eq!(answer.header("authorization"), None, "{door}");
    assert_eq!(answer.header("location"), None, "{door}");
}

async fn started(schema: &Arc<StoreSchema>) -> Harness {
    Harness::start_with(Options {
        functions: true,
        store: Some(schema.clone()),
        ..Options::default()
    })
    .await
}

/// [`started`], journaling in memory, so the audit file stays free for the
/// processes that follow.
async fn started_before_restarts(schema: &Arc<StoreSchema>) -> Harness {
    Harness::start_with(Options {
        functions: true,
        store: Some(schema.clone()),
        audit_sink: Some(AuditSink::default()),
        ..Options::default()
    })
    .await
}

/// The maintainer's test 1, extended. A person signs in, Session stops, and
/// the same cookie is still signed in to another process. A party chosen
/// there survives a crash. The database holds no cookie, token, subject,
/// party, return path or `state` in clear.
#[tokio::test]
async fn a_signed_in_person_and_their_chosen_party_survive_restarts() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started_before_restarts(&schema).await;
    let signed = harness.sign_in("/apply/", "person-restarted").await;
    let before = harness.get("/session/me", Some(&signed.cookie)).await;
    assert_eq!(before.status, StatusCode::OK);
    assert_eq!(before.json()["actingFor"], Value::Null);
    harness.stop().await;

    let first = process(&harness, "first").await;
    let http = browser();
    let me = get(
        &http,
        format!("{}/session/me", harness.public),
        &signed.cookie,
    )
    .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json(), before.json(), "the same person, read back");
    let chosen = choose(&http, &harness, &signed.cookie, PARTY).await;
    assert!(chosen.status.is_success(), "{}", chosen.body);
    let with_party = get(
        &http,
        format!("{}/session/me", harness.public),
        &signed.cookie,
    )
    .await;
    assert_eq!(with_party.json()["actingFor"]["party"], PARTY);
    drop(first);

    let second = process(&harness, "second").await;
    let http = browser();
    let me = get(
        &http,
        format!("{}/session/me", harness.public),
        &signed.cookie,
    )
    .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json(), with_party.json(), "the party survives the crash");
    let check = get(
        &http,
        format!("{}/check/api/registry/records", harness.check),
        &signed.cookie,
    )
    .await;
    assert_eq!(check.status, StatusCode::OK);
    let access = bearer(&check).to_owned();
    drop(second);

    let rows = schema.rows().await;
    assert!(!rows.is_empty(), "the session is stored");
    let (_, cookie) = signed.cookie.split_once('=').expect("a cookie pair");
    assert_not_stored(&rows, "cookie", cookie);
    assert_not_stored(&rows, "subject", "person-restarted");
    assert_not_stored(&rows, "party", PARTY);
    assert_not_stored(&rows, "return path", "/apply/");
    assert_not_stored(&rows, "access token", &access);
    for (_, refresh) in harness.issuer.issued_refresh_tokens() {
        assert_not_stored(&rows, "refresh token", &refresh);
    }
    for request in harness.issuer.authorize_log() {
        assert_not_stored(&rows, "state", &request["state"]);
    }
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// A staff sign-in takes two hops. The browser comes back from the first to
/// one process and from the second to another. The sign-in in progress is
/// kept, sealed, between the two callbacks, with the grant of its finished
/// hop, and the session it opens holds that grant.
#[tokio::test]
async fn a_sign_in_in_progress_survives_a_restart_between_two_hops() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started_before_restarts(&schema).await;
    let started = harness.start_sign_in("/staff/queue").await;
    assert_eq!(started.status, StatusCode::FOUND);
    let flow = started
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let callback = harness
        .authorize_as(started.location(), "person-in-flight")
        .await;
    let first_hop = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(first_hop.status, StatusCode::FOUND, "{}", first_hop.body);
    let flow = first_hop
        .cookie_pair(support::FLOW_COOKIE)
        .expect("the second hop's flow cookie");
    let location = first_hop.location().to_owned();
    harness.stop().await;

    let rows = schema.rows().await;
    assert_eq!(rows.len(), 1, "one sign-in in progress");
    let state = url::Url::parse(&location)
        .expect("the authorization URL")
        .query_pairs()
        .find(|(name, _)| name == "state")
        .expect("a state")
        .1
        .into_owned();
    assert_not_stored(&rows, "state", &state);
    assert_not_stored(&rows, "return path", "/staff/queue");
    let (_, flow_value) = flow.split_once('=').expect("a cookie pair");
    assert_not_stored(&rows, "flow cookie", flow_value);
    for (_, refresh) in harness.issuer.issued_refresh_tokens() {
        assert_not_stored(&rows, "the first hop's refresh token", &refresh);
    }

    let _restarted = process(&harness, "restarted").await;
    let callback = harness.authorize_as(&location, "person-in-flight").await;
    let finished = page(
        browser()
            .get(callback)
            .header("cookie", &flow)
            .send()
            .await
            .expect("callback"),
    )
    .await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
    assert_eq!(finished.continue_path().as_deref(), Some("/staff/queue"));
    let cookie = finished
        .cookie_pair(SESSION_COOKIE)
        .expect("a session cookie");
    let http = browser();
    let me = get(&http, format!("{}/session/me", harness.public), &cookie).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(harness.issuer.authorize_calls(), 2, "two hops");
    // The first hop's grant, read back from the sign-in the first process
    // stored: two codes were redeemed and nothing was renewed.
    for (route, audience) in [
        ("/api/registry/records", PERSON_AUDIENCE),
        ("/api/casework/cases", CASEWORK_AUDIENCE),
    ] {
        let check = get(&http, format!("{}/check{route}", harness.check), &cookie).await;
        assert_eq!(check.status, StatusCode::OK, "{route}");
        assert_eq!(audience_of(bearer(&check)), audience, "{route}");
    }
    assert_eq!(harness.issuer.token_calls(), 2);
    assert_eq!(harness.issuer.refresh_calls(), 0);
    assert!(
        schema.rows().await.len() == 1,
        "the sign-in is taken, the session kept"
    );
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// Runs the binary on the document `harness` wrote, expects it to refuse to
/// start, and returns what it wrote to standard error.
async fn refused_start(harness: &Harness) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-session"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("REGISTRY_SESSION_LOG")
        .arg("--runtime-config")
        .arg(harness.runtime_path())
        .args(["--posture", "development"]);
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::task::spawn_blocking(move || command.output()),
    )
    .await
    .expect("the start ends in time")
    .expect("the start")
    .expect("run Session");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    stderr
}

/// The start checks of the store, on the real binary. A key that is not 32
/// bytes, a database that does not answer, and a runtime role nobody may
/// grant are refused with a sentence that names the member at fault and no
/// value. A runtime role the migration role grants serves.
#[tokio::test]
async fn a_start_refuses_a_store_it_cannot_use_and_grants_a_runtime_role() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started_before_restarts(&schema).await;
    let signed = harness.sign_in("/apply/", "person-granted").await;
    harness.stop().await;
    let secrets = harness.runtime_path().with_file_name("secrets");
    let read = |name: &str| std::fs::read(secrets.join(name)).expect("a secret");
    let (key, runtime_url, migration_url) = (
        read("session-sealing-key"),
        String::from_utf8(read("session-store-runtime-url")).expect("utf-8"),
        read("session-store-migration-url"),
    );
    let values = |stderr: &str| {
        assert!(!stderr.contains(&schema.name), "{stderr}");
        assert!(!stderr.contains("postgres://"), "{stderr}");
    };

    support::write_secret(&secrets, "session-sealing-key", &[0x41; 31]);
    let stderr = refused_start(&harness).await;
    assert!(
        stderr.contains("session.store.sealingKeys.current.keyRef must hold exactly 32 bytes"),
        "{stderr}"
    );
    support::write_secret(&secrets, "session-sealing-key", &key);

    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut unreachable = url::Url::parse(&runtime_url).expect("the runtime URL");
    unreachable
        .set_port(Some(closed.local_addr().expect("address").port()))
        .expect("a port");
    drop(closed);
    support::write_secret(
        &secrets,
        "session-store-runtime-url",
        unreachable.as_str().as_bytes(),
    );
    let stderr = refused_start(&harness).await;
    assert!(
        stderr.contains(
            "the session store database could not be reached over session.store.database.runtimeUrlRef"
        ),
        "{stderr}"
    );
    values(&stderr);

    // A role of its own, with no privilege on the schema.
    let role = format!("{}_runtime", schema.name);
    let password = support::random(24);
    schema
        .client()
        .await
        .batch_execute(&format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'"))
        .await
        .expect("create the runtime role");
    let mut as_role = url::Url::parse(&runtime_url).expect("the runtime URL");
    as_role.set_username(&role).expect("a user");
    as_role.set_password(Some(&password)).expect("a password");
    support::write_secret(
        &secrets,
        "session-store-runtime-url",
        as_role.as_str().as_bytes(),
    );
    support::write_secret(
        &secrets,
        "session-store-migration-url",
        as_role.as_str().as_bytes(),
    );
    let stderr = refused_start(&harness).await;
    assert!(
        stderr.contains("the session store could not be prepared"),
        "{stderr}"
    );
    values(&stderr);
    assert!(!stderr.contains(&password), "{stderr}");

    // The migration role grants the runtime role what it needs.
    support::write_secret(&secrets, "session-store-migration-url", &migration_url);
    let granted = process(&harness, "granted").await;
    let me = get(
        &browser(),
        format!("{}/session/me", harness.public),
        &signed.cookie,
    )
    .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    drop(granted);

    let admin = schema.client().await;
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
    admin
        .batch_execute(&format!("DROP ROLE {role}"))
        .await
        .expect("drop the runtime role");
}

/// The start explains each database setup error an operator meets, on the
/// real binary, naming the member at fault and no value: credentials the
/// server refuses, a role it does not let log in, a database it does not
/// have, a runtime role that may not read the tables, a migration role that may
/// not reach or create in its schema, and a runtime role whose search order
/// finds the store's tables nowhere or in another schema than the one the
/// migration role prepared. A search order that names another schema first
/// but still resolves the tables in the prepared one starts.
#[tokio::test]
async fn a_start_explains_database_setup_errors() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started_before_restarts(&schema).await;
    harness.stop().await;
    let secrets = harness.runtime_path().with_file_name("secrets");
    let read = |name: &str| {
        String::from_utf8(std::fs::read(secrets.join(name)).expect("a secret")).expect("utf-8")
    };
    let (runtime_url, migration_url) = (
        read("session-store-runtime-url"),
        read("session-store-migration-url"),
    );
    let values = |stderr: &str| {
        assert!(!stderr.contains(&schema.name), "{stderr}");
        assert!(!stderr.contains("postgres://"), "{stderr}");
        assert!(!stderr.contains("postgresql://"), "{stderr}");
    };
    let refused_with = |member: &'static str, url: String| {
        support::write_secret(&secrets, member, url.as_bytes());
        async { refused_start(&harness).await }
    };
    let restore = || {
        support::write_secret(
            &secrets,
            "session-store-runtime-url",
            runtime_url.as_bytes(),
        );
        support::write_secret(
            &secrets,
            "session-store-migration-url",
            migration_url.as_bytes(),
        );
    };

    let mut wrong_password = url::Url::parse(&runtime_url).expect("the runtime URL");
    wrong_password
        .set_password(Some("not-the-password"))
        .expect("a password");
    let stderr = refused_with("session-store-runtime-url", wrong_password.to_string()).await;
    assert!(
        stderr.contains(
            "the session store database refused the credentials in session.store.database.runtimeUrlRef"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("not-the-password"), "{stderr}");
    values(&stderr);
    restore();

    // A role that may not log in: the server refuses the connection, not a
    // password.
    let admin = schema.client().await;
    let barred = format!("{}_barred", schema.name);
    let barred_password = support::random(24);
    admin
        .batch_execute(&format!(
            "CREATE ROLE {barred} NOLOGIN PASSWORD '{barred_password}'"
        ))
        .await
        .expect("create a role that may not log in");
    let mut as_barred = url::Url::parse(&runtime_url).expect("the runtime URL");
    as_barred.set_username(&barred).expect("a user");
    as_barred
        .set_password(Some(&barred_password))
        .expect("a password");
    let stderr = refused_with("session-store-runtime-url", as_barred.to_string()).await;
    assert!(
        stderr.contains(
            "the session store database refused the connection over session.store.database.runtimeUrlRef: \
             check that the role it names may log in, and that the server's pg_hba.conf admits"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains(&barred_password), "{stderr}");
    assert!(!stderr.contains(&barred), "{stderr}");
    values(&stderr);
    restore();

    let mut no_database = url::Url::parse(&runtime_url).expect("the runtime URL");
    no_database.set_path("/no_such_session_database");
    let stderr = refused_with("session-store-runtime-url", no_database.to_string()).await;
    assert!(
        stderr.contains(
            "session.store.database.runtimeUrlRef names a database the server does not have"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("no_such_session_database"), "{stderr}");
    values(&stderr);
    restore();

    // An empty schema alone on the runtime role's search order: the store's
    // tables resolve nowhere.
    let elsewhere = format!("{}_elsewhere", schema.name);
    admin
        .batch_execute(&format!("CREATE SCHEMA {elsewhere}"))
        .await
        .expect("create another schema");
    let searching = |path: String| {
        runtime_url.replace(
            &format!("search_path%3D{}", schema.name),
            &format!("search_path%3D{path}"),
        )
    };
    let stderr = refused_with("session-store-runtime-url", searching(elsewhere.clone())).await;
    assert!(
        stderr.contains(
            "the runtime connection over session.store.database.runtimeUrlRef does not find the session tables on its search_path"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains(&elsewhere), "{stderr}");
    values(&stderr);
    restore();

    // The empty schema first and the prepared one after it, as a
    // `"$user", session` search order with a `$user` schema has it: the
    // tables still resolve in the prepared schema, and Session starts.
    support::write_secret(
        &secrets,
        "session-store-runtime-url",
        searching(format!("{elsewhere}%2C{}", schema.name)).as_bytes(),
    );
    drop(process(&harness, "extra-schema-first").await);
    restore();

    // A second schema that holds tables of the same names, ahead of the
    // prepared one: the runtime role would read and write those.
    let shadow = format!("{}_shadow", schema.name);
    admin
        .batch_execute(&format!(
            "CREATE SCHEMA {shadow}; \
             CREATE TABLE {shadow}.sessions (LIKE {name}.sessions); \
             CREATE TABLE {shadow}.pending_sign_ins (LIKE {name}.pending_sign_ins); \
             CREATE TABLE {shadow}.review_tokens (LIKE {name}.review_tokens)",
            name = schema.name
        ))
        .await
        .expect("create a shadowing schema");
    let stderr = refused_with(
        "session-store-runtime-url",
        searching(format!("{shadow}%2C{}", schema.name)),
    )
    .await;
    assert!(
        stderr.contains(
            "the runtime role resolves the session tables in another schema than the one the migration role prepared"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains(&shadow), "{stderr}");
    values(&stderr);
    restore();

    // A runtime URL whose options switch to a role that may use the schema
    // but not read its tables.
    let reader = format!("{}_reader", schema.name);
    admin
        .batch_execute(&format!(
            "CREATE ROLE {reader} NOLOGIN; GRANT USAGE ON SCHEMA {name} TO {reader}",
            name = schema.name
        ))
        .await
        .expect("create a role without table privileges");
    let stderr = refused_with(
        "session-store-runtime-url",
        runtime_url.replace(
            &format!("search_path%3D{}", schema.name),
            &format!("search_path%3D{}%20-crole%3D{reader}", schema.name),
        ),
    )
    .await;
    assert!(
        stderr.contains(
            "the runtime connection over session.store.database.runtimeUrlRef cannot read the session \
             tables the migration role prepared: grant the role it acts as SELECT, INSERT, UPDATE and \
             DELETE on sessions, pending_sign_ins and review_tokens"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains(&reader), "{stderr}");
    values(&stderr);
    restore();

    // A migration role that may use the schema but not create in it, and one
    // that may not use it at all.
    let role = format!("{}_migrator", schema.name);
    let password = support::random(24);
    admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'; \
             CREATE SCHEMA {name}_empty; GRANT USAGE ON SCHEMA {name}_empty TO {role}",
            name = schema.name
        ))
        .await
        .expect("create the migration role");
    let mut as_role = url::Url::parse(&migration_url).expect("the migration URL");
    as_role.set_username(&role).expect("a user");
    as_role.set_password(Some(&password)).expect("a password");
    let stderr = refused_with(
        "session-store-migration-url",
        as_role.to_string().replace(
            &format!("search_path%3D{}", schema.name),
            &format!("search_path%3D{}_empty", schema.name),
        ),
    )
    .await;
    assert!(
        stderr.contains("the migration role may not create the session tables in its schema"),
        "{stderr}"
    );
    values(&stderr);
    let stderr = refused_with("session-store-migration-url", as_role.to_string()).await;
    assert!(
        stderr.contains("the migration connection has no current schema on its search_path"),
        "{stderr}"
    );
    assert!(stderr.contains("USAGE"), "{stderr}");
    values(&stderr);
    assert!(!stderr.contains(&password), "{stderr}");
    restore();

    admin
        .batch_execute(&format!(
            "DROP SCHEMA {elsewhere} CASCADE; DROP SCHEMA {shadow} CASCADE; \
             DROP SCHEMA {name}_empty CASCADE; DROP ROLE {role}; \
             DROP OWNED BY {barred}, {reader}; DROP ROLE {barred}; DROP ROLE {reader}",
            name = schema.name
        ))
        .await
        .expect("drop the test's schemas and role");
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// A TCP relay between Session and the test server. It counts the
/// statements Session sends and the round trips they take, keeps the text
/// of each statement it executes, and can cut every connection and refuse
/// new ones, as a network outage would.
struct Relay {
    address: SocketAddr,
    statements: Arc<AtomicU64>,
    round_trips: Arc<AtomicU64>,
    executed: Arc<Mutex<Vec<String>>>,
    open: Arc<AtomicBool>,
    cut: watch::Sender<u64>,
}

impl Relay {
    async fn start(server: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let relay = Self {
            address: listener.local_addr().expect("address"),
            statements: Arc::default(),
            round_trips: Arc::default(),
            executed: Arc::default(),
            open: Arc::new(AtomicBool::new(true)),
            cut: watch::channel(0).0,
        };
        let (statements, round_trips, executed, open, cut) = (
            relay.statements.clone(),
            relay.round_trips.clone(),
            relay.executed.clone(),
            relay.open.clone(),
            relay.cut.clone(),
        );
        tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                if !open.load(Ordering::Acquire) {
                    continue;
                }
                let (statements, round_trips, executed) =
                    (statements.clone(), round_trips.clone(), executed.clone());
                let mut cut = cut.subscribe();
                tokio::spawn(async move {
                    let Ok(outbound) = TcpStream::connect(server).await else {
                        return;
                    };
                    let (mut from_session, mut to_session) = inbound.into_split();
                    let (mut from_server, mut to_server) = outbound.into_split();
                    tokio::select! {
                        _ = count(&mut from_session, &mut to_server, &statements, &round_trips, &executed) => {}
                        _ = tokio::io::copy(&mut from_server, &mut to_session) => {}
                        _ = cut.changed() => {}
                    }
                });
            }
        });
        relay
    }

    /// Ends every relayed connection and refuses new ones.
    fn cut(&self) {
        self.open.store(false, Ordering::Release);
        self.cut.send_modify(|generation| *generation += 1);
    }

    fn reopen(&self) {
        self.open.store(true, Ordering::Release);
    }

    /// The statements and round trips counted since the last call.
    fn take(&self) -> (u64, u64) {
        (
            self.statements.swap(0, Ordering::AcqRel),
            self.round_trips.swap(0, Ordering::AcqRel),
        )
    }

    /// The text of each statement executed since the last call, in order.
    fn executed(&self) -> Vec<String> {
        std::mem::take(&mut *self.executed.lock().expect("lock"))
    }

    /// Waits until Session has sent nothing for `quiet`.
    async fn settle(&self, quiet: Duration) {
        loop {
            self.take();
            self.executed();
            tokio::time::sleep(quiet).await;
            if self.take() == (0, 0) {
                return;
            }
        }
    }
}

/// Forwards what Session sends, counting a simple query as one statement
/// and one round trip, an `Execute` as one statement and a `Sync` as one
/// round trip. Each simple query and `Execute` adds its text to `executed`.
async fn count(
    from: &mut OwnedReadHalf,
    to: &mut OwnedWriteHalf,
    statements: &AtomicU64,
    round_trips: &AtomicU64,
    executed: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    // The text of each statement parsed on this connection by its name, and
    // of the statement bound last, which the next `Execute` runs.
    let mut parsed = HashMap::new();
    let mut bound = String::new();
    // Untagged messages come first: an SSL or GSS request, answered with a
    // single byte, and then the startup message.
    loop {
        let length = from.read_u32().await?;
        let mut body = vec![0; length as usize - 4];
        from.read_exact(&mut body).await?;
        to.write_u32(length).await?;
        to.write_all(&body).await?;
        let code = u32::from_be_bytes(body[..4].try_into().expect("a request code"));
        if code != 80_877_103 && code != 80_877_104 {
            break;
        }
    }
    loop {
        let tag = from.read_u8().await?;
        let length = from.read_u32().await?;
        let mut body = vec![0; length as usize - 4];
        from.read_exact(&mut body).await?;
        match tag {
            b'Q' => {
                executed
                    .lock()
                    .expect("lock")
                    .push(c_string(&body).0.to_owned());
                statements.fetch_add(1, Ordering::AcqRel);
                round_trips.fetch_add(1, Ordering::AcqRel);
            }
            b'P' => {
                let (name, rest) = c_string(&body);
                parsed.insert(name.to_owned(), c_string(rest).0.to_owned());
            }
            b'B' => {
                let (_portal, rest) = c_string(&body);
                bound = parsed.get(c_string(rest).0).cloned().unwrap_or_default();
            }
            b'E' => {
                executed.lock().expect("lock").push(bound.clone());
                statements.fetch_add(1, Ordering::AcqRel);
            }
            b'S' => {
                round_trips.fetch_add(1, Ordering::AcqRel);
            }
            _ => {}
        }
        to.write_u8(tag).await?;
        to.write_u32(length).await?;
        to.write_all(&body).await?;
    }
}

/// The text up to the first zero byte of `bytes`, and what follows it.
fn c_string(bytes: &[u8]) -> (&str, &[u8]) {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .expect("a C string");
    (
        std::str::from_utf8(&bytes[..end]).expect("utf-8"),
        &bytes[end + 1..],
    )
}

/// Whether `statement` is the review read: the one statement that finds the
/// sessions holding a Casework bearer through the bearer index.
fn is_review_read(statement: &str) -> bool {
    statement.starts_with("SELECT") && statement.contains("FROM review_tokens")
}

/// Section 4 of the store ruling, on PostgreSQL: a module check, who-am-I
/// and a page function admission each make one statement in one round
/// trip, and a swap one before its audit and one after.
#[tokio::test]
async fn a_module_check_makes_one_statement() {
    let server = StoreSchema::create().await;
    let relay = Relay::start(server.server()).await;
    let schema = Arc::new(server.with_relay(relay.address));
    let harness = started(&schema).await;
    let signed = harness.sign_in("/apply/", "person-counted").await;
    // The reaper sweeps at start and every 15 seconds after: count between
    // two sweeps.
    relay.settle(Duration::from_millis(300)).await;
    let counted = Instant::now();

    let check = harness
        .check("GET", "/api/registry/records", Some(&signed.cookie))
        .await;
    assert_eq!(check.status, StatusCode::OK);
    assert_eq!(relay.take(), (1, 1), "a module check");

    let me = harness.get("/session/me", Some(&signed.cookie)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(relay.take(), (1, 1), "who-am-I");

    let admitted = function_call(&harness, &signed.cookie).await;
    assert_eq!(admitted.status, StatusCode::OK, "{}", admitted.body);
    assert_eq!(relay.take(), (1, 1), "a page function admission");
    let pass = admitted
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();

    let swapped = swap(&harness, &pass).await;
    assert_eq!(swapped.status, StatusCode::OK, "{}", swapped.body);
    assert_eq!(relay.take(), (2, 2), "a swap");
    assert!(
        counted.elapsed() < Duration::from_secs(10),
        "counted between two sweeps"
    );
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// The paired measurement of section 4: the same build and the same module
/// check, with a token that is not due, once on each backend. It prints the
/// median and the 99th percentile of each.
#[tokio::test]
async fn the_paired_measurement_of_a_module_check() {
    const ROUNDS: usize = 2000;
    let schema = Arc::new(StoreSchema::create().await);
    let postgres = started(&schema).await;
    let memory = Harness::start_with(Options {
        functions: true,
        ..Options::default()
    })
    .await;
    let on_postgres = postgres.sign_in("/apply/", "person-measured").await;
    let in_memory = memory.sign_in("/apply/", "person-measured").await;
    let mut times = [Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS)];
    for round in 0..ROUNDS + 100 {
        for (index, (harness, cookie)) in [(&memory, &in_memory), (&postgres, &on_postgres)]
            .into_iter()
            .enumerate()
        {
            let started = Instant::now();
            let check = harness
                .check("GET", "/api/registry/records", Some(&cookie.cookie))
                .await;
            let took = started.elapsed();
            assert_eq!(check.status, StatusCode::OK);
            // The first hundred rounds warm both up.
            if round >= 100 {
                times[index].push(took);
            }
        }
    }
    for (name, mut times) in ["memory", "postgres"].into_iter().zip(times) {
        times.sort();
        let at = |share: f64| times[((times.len() as f64 * share) as usize).min(times.len() - 1)];
        eprintln!(
            "paired module check on {name}: {} checks, median {} us, p99 {} us",
            times.len(),
            at(0.5).as_micros(),
            at(0.99).as_micros()
        );
    }
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// The store part of the maintainer's test 4. With the database out of
/// reach, every door of section 8 answers `503 session.unavailable` and
/// readiness fails. Once it is back, the same session serves again.
#[tokio::test]
async fn every_door_answers_unavailable_while_the_database_is_out_and_recovers() {
    let server = StoreSchema::create().await;
    let relay = Relay::start(server.server()).await;
    let schema = Arc::new(server.with_relay(relay.address));
    let harness = started(&schema).await;
    let signed = harness.sign_in("/apply/", "person-outage").await;
    let admitted = function_call(&harness, &signed.cookie).await;
    let pass = admitted
        .header("registry-call-pass")
        .expect("a pass")
        .to_owned();
    let started = harness.start_sign_in("/apply/").await;
    let flow = started
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let callback = harness
        .authorize_as(started.location(), "person-later")
        .await;
    let ready = |base: String| {
        let http = harness.http.clone();
        async move {
            page(
                http.get(format!("{base}/readyz"))
                    .send()
                    .await
                    .expect("readyz"),
            )
            .await
        }
    };
    let journaled_before = journaled(&harness);

    relay.cut();
    for (door, answer) in [
        (
            "page route",
            harness
                .check("GET", "/apply/form", Some(&signed.cookie))
                .await,
        ),
        (
            "module check",
            harness
                .check("GET", "/api/registry/records", Some(&signed.cookie))
                .await,
        ),
        (
            "function admission",
            function_call(&harness, &signed.cookie).await,
        ),
        ("pass swap", swap(&harness, &pass).await),
        (
            "who-am-I",
            harness.get("/session/me", Some(&signed.cookie)).await,
        ),
        ("sign-in start", harness.start_sign_in("/apply/").await),
        (
            "party choice",
            choose(&harness.http, &harness, &signed.cookie, PARTY).await,
        ),
        (
            "party clear",
            clear(&harness.http, &harness, &signed.cookie).await,
        ),
    ] {
        unavailable(&answer, door);
    }
    let finished = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(finished.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        finished.body.contains("sign-in-unavailable"),
        "{}",
        finished.body
    );
    let signed_out = harness
        .sign_out(Some(&signed.cookie), &[("origin", harness.public.as_str())])
        .await;
    unavailable(&signed_out, "sign-out");
    assert_eq!(
        signed_out.set_cookie(SESSION_COOKIE),
        None,
        "the cookie is kept"
    );
    for base in [
        harness.check.clone(),
        harness.pass.clone().expect("a pass listener"),
    ] {
        let readiness = ready(base).await;
        assert_eq!(readiness.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(readiness.json()["store"], "unavailable");
        assert_eq!(readiness.json()["ready"], false);
    }
    let health = harness
        .http
        .get(format!("{}/healthz", harness.check))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), 200);
    let journaled_during = journaled(&harness);
    let added = &journaled_during[journaled_before.len()..];
    assert!(
        !added.iter().any(
            |action| ["sign-out", "acting-for-set", "acting-for-cleared"]
                .contains(&action.as_str())
        ),
        "{added:?}"
    );

    relay.reopen();
    for base in [
        harness.check.clone(),
        harness.pass.clone().expect("a pass listener"),
    ] {
        let readiness = ready(base).await;
        assert_eq!(readiness.status, StatusCode::OK, "{}", readiness.body);
        assert_eq!(readiness.json()["store"], "ready");
    }
    let me = harness.get("/session/me", Some(&signed.cookie)).await;
    assert_eq!(me.status, StatusCode::OK, "the session survives the outage");
    let check = harness
        .check("GET", "/api/registry/records", Some(&signed.cookie))
        .await;
    assert_eq!(check.status, StatusCode::OK);
    assert_eq!(swap(&harness, &pass).await.status, StatusCode::OK);
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// Makes every commit that `event` reached on `sessions` fail, after the
/// statements before it have run.
async fn refuse_commits_after(schema: &StoreSchema, event: &str) {
    schema
        .client()
        .await
        .batch_execute(&format!(
            "CREATE OR REPLACE FUNCTION refuse_commit() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
             CREATE CONSTRAINT TRIGGER refuse_commit AFTER {event} ON sessions \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_commit();"
        ))
        .await
        .expect("refuse commits");
}

async fn allow_commits(schema: &StoreSchema) {
    schema
        .client()
        .await
        .batch_execute("DROP TRIGGER refuse_commit ON sessions")
        .await
        .expect("allow commits");
}

/// A party clear whose reads succeed and whose commit fails answers 503,
/// writes no entry and keeps the party. The in-memory double fails only a
/// first read, so this is the case it cannot reach.
#[tokio::test]
async fn a_party_clear_whose_commit_fails_after_its_reads_keeps_the_party() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let signed = harness.sign_in("/apply/", "person-clearing").await;
    let chosen = choose(&harness.http, &harness, &signed.cookie, PARTY).await;
    assert!(chosen.status.is_success(), "{}", chosen.body);

    refuse_commits_after(&schema, "UPDATE").await;
    let cleared = clear(&harness.http, &harness, &signed.cookie).await;
    unavailable(&cleared, "a party clear whose commit fails");
    allow_commits(&schema).await;

    assert!(!journaled(&harness).contains(&"acting-for-cleared".to_owned()));
    let me = harness.get("/session/me", Some(&signed.cookie)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["actingFor"]["party"], PARTY, "the party is kept");
    let cleared = clear(&harness.http, &harness, &signed.cookie).await;
    assert!(cleared.status.is_success(), "{}", cleared.body);
    assert!(journaled(&harness).contains(&"acting-for-cleared".to_owned()));
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// A sign-out whose removal is read and whose commit fails answers 503 and
/// keeps the cookie, writes no `sign-out` entry, and still revokes the
/// refresh token it read.
#[tokio::test]
async fn tokens_read_before_a_failed_sign_out_are_revoked() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let signed = harness.sign_in("/apply/", "person-leaving").await;
    harness.issuer.wait_live_families(1).await;

    refuse_commits_after(&schema, "DELETE").await;
    let signed_out = harness
        .sign_out(Some(&signed.cookie), &[("origin", harness.public.as_str())])
        .await;
    unavailable(&signed_out, "a sign-out whose commit fails");
    assert_eq!(
        signed_out.set_cookie(SESSION_COOKIE),
        None,
        "the cookie is kept"
    );
    harness.issuer.wait_live_families(0).await;
    assert!(!journaled(&harness).contains(&"sign-out".to_owned()));
    allow_commits(&schema).await;

    // The row stayed. Signing out again ends it.
    assert_eq!(schema.rows().await.len(), 1);
    let signed_out = harness
        .sign_out(Some(&signed.cookie), &[("origin", harness.public.as_str())])
        .await;
    assert_eq!(signed_out.status, StatusCode::SEE_OTHER);
    assert!(journaled(&harness).contains(&"sign-out".to_owned()));
    assert!(schema.rows().await.is_empty());
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// Makes every delete of a `sessions` row fail as it runs, before the
/// statement reads the row.
async fn refuse_deletes(schema: &StoreSchema) {
    schema
        .client()
        .await
        .batch_execute(
            "CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
             CREATE TRIGGER refuse_delete BEFORE DELETE ON sessions \
             FOR EACH ROW EXECUTE FUNCTION refuse_delete();",
        )
        .await
        .expect("refuse deletes");
}

async fn stored_sessions(schema: &StoreSchema) -> i64 {
    schema
        .client()
        .await
        .query_one("SELECT count(*) FROM sessions", &[])
        .await
        .expect("count the sessions")
        .get(0)
}

/// Section 3 of the store ruling, on PostgreSQL. A sign-in stores its
/// session, and the next store call fails, so the answer carries no cookie
/// and the sign-in's guard drops while the database still refuses to remove
/// the row. The guard revokes its own copy of the refresh token, nothing
/// journals the session as ended, and the row stays through a sweep while
/// it is live. Once its deadline has passed, the sweep removes it and queues
/// its token again.
#[tokio::test]
async fn an_undelivered_sign_in_left_by_a_database_failure_is_swept_at_its_expiry() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let held = harness.sign_in("/apply/", "person-held").await;
    harness.issuer.wait_live_families(1).await;
    let started = harness.start_sign_in("/apply/").await;
    let flow = started.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
    let callback = harness
        .authorize_as(started.location(), "person-undelivered")
        .await;

    // The browser still presents the session it held. Ending that session is
    // the first store call after the new session is stored. It fails, and so
    // does the guard's removal of the new session.
    refuse_deletes(&schema).await;
    let failed = harness
        .callback(&callback, Some(&format!("{flow}; {}", held.cookie)))
        .await;
    assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        failed.body.contains("sign-in-unavailable"),
        "{}",
        failed.body
    );
    assert_eq!(failed.set_cookie(SESSION_COOKIE), None, "nothing delivered");
    // The undelivered session's family is revoked from the guard's copy. The
    // held session's family stays live.
    harness.issuer.wait_live_families(1).await;
    let issued = harness.issuer.issued_refresh_tokens();
    let (client, undelivered) = issued.last().expect("the undelivered session's token");
    assert_eq!(client, CITIZEN_CLIENT);
    assert_eq!(
        harness.issuer.try_refresh(client, undelivered).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(stored_sessions(&schema).await, 2, "the row stays");
    assert!(
        !journaled(&harness).contains(&"session-ended".to_owned()),
        "no session is journaled as ended"
    );
    schema
        .client()
        .await
        .batch_execute("DROP TRIGGER refuse_delete ON sessions")
        .await
        .expect("allow deletes");

    // Live until its deadline: a sweep leaves it.
    assert_eq!(harness.store.reap().await, (0, 0));
    assert_eq!(stored_sessions(&schema).await, 2, "a live row stays");

    // Past its deadline, the sweep removes it and queues its token again.
    schema
        .client()
        .await
        .batch_execute(
            "UPDATE sessions SET deadline = statement_timestamp() - interval '1 second' \
             WHERE admitted = (SELECT max(admitted) FROM sessions)",
        )
        .await
        .expect("move the undelivered session's deadline");
    let revoked = harness.issuer.revoke_calls();
    assert_eq!(harness.store.reap().await, (0, 1));
    assert_eq!(stored_sessions(&schema).await, 1, "the row is swept");
    tokio::time::timeout(Duration::from_secs(10), async {
        while harness.issuer.revoke_calls() == revoked {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sweep queues the token again");
    let me = harness.get("/session/me", Some(&held.cookie)).await;
    assert_eq!(me.status, StatusCode::OK, "the held session is untouched");
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// Moves the deadline of every row of `table` by `interval`, on the
/// database's clock.
async fn move_deadlines(schema: &StoreSchema, table: &str, interval: &str) {
    schema
        .client()
        .await
        .batch_execute(&format!(
            "UPDATE {table} SET deadline = statement_timestamp() + interval '{interval}'"
        ))
        .await
        .expect("move the deadlines");
}

/// A person's fourth
/// sign-in replaces their oldest session and no other: its row goes, its
/// refresh token is revoked, and it is journaled as ended.
#[tokio::test]
async fn a_fourth_sign_in_replaces_the_persons_oldest_session() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let mut cookies = Vec::new();
    for _ in 0..4 {
        cookies.push(harness.sign_in("/apply/", "person-at-limit").await.cookie);
    }
    let issued = harness.issuer.issued_refresh_tokens();
    assert_eq!(issued.len(), 4);
    harness.issuer.wait_live_families(3).await;
    let (client, oldest) = &issued[0];
    assert_eq!(
        harness.issuer.try_refresh(client, oldest).await,
        StatusCode::BAD_REQUEST,
        "the oldest session's token was revoked"
    );
    assert_eq!(stored_sessions(&schema).await, 3);
    let oldest = harness.get("/session/me", Some(&cookies[0])).await;
    assert_eq!(oldest.status, StatusCode::UNAUTHORIZED);
    for cookie in &cookies[1..] {
        let me = harness.get("/session/me", Some(cookie)).await;
        assert_eq!(me.status, StatusCode::OK);
    }
    let ended = journaled(&harness)
        .iter()
        .filter(|action| *action == "session-ended")
        .count();
    assert_eq!(ended, 1, "the replaced session is journaled once");
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// A read that finds its
/// session over ends it there, before any sweep: the row goes and its
/// refresh token is revoked.
#[tokio::test]
async fn a_read_that_finds_its_session_over_ends_it() {
    let begun = Instant::now();
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let signed = harness.sign_in("/apply/", "person-over").await;
    harness.issuer.wait_live_families(1).await;

    move_deadlines(&schema, "sessions", "-1 second").await;
    let me = harness.get("/session/me", Some(&signed.cookie)).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        stored_sessions(&schema).await,
        0,
        "the read removed the row"
    );
    assert!(
        begun.elapsed() < Duration::from_secs(15),
        "ended before the reaper's second sweep"
    );
    harness.issuer.wait_live_families(0).await;
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// An external kind's session ends when its first exchanged token expires,
/// and the seal holds that deadline. Here the Casework token lasts two
/// seconds and the person token ten minutes. A row whose `deadline` column is
/// moved an hour on still reads as over at the sealed deadline: a module
/// check for the person audience, whose token is still valid, and the cookie
/// read both answer `session.expired`.
#[tokio::test]
async fn a_session_reads_as_over_at_its_sealed_deadline_whatever_its_row_says() {
    let schema = Arc::new(StoreSchema::create().await);
    let journal = AuditSink::default();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("sign-in key");
    let mut provider = None;
    let harness = Harness::start_with_issuer(
        Options {
            store: Some(schema.clone()),
            audit_sink: Some(journal.clone()),
            ..Options::default()
        },
        |issuer, secrets, document| {
            let (external, config) = external_kind(issuer, secrets, &document, STAFF_CLIENT, &key);
            provider = Some(external);
            config
        },
    )
    .await;
    let _provider = provider.expect("external provider");
    harness
        .issuer
        .exchange_answers(vec![json!({"expires_in": 600}), json!({"expires_in": 2})]);
    let staff = harness.sign_in("/staff/", "person-sealed-deadline").await;
    let signed_in = Instant::now();
    move_deadlines(&schema, "sessions", "1 hour").await;
    let me = harness.get("/session/me", Some(&staff.cookie)).await;
    assert_eq!(me.status, StatusCode::OK, "live before its sealed deadline");

    tokio::time::sleep_until((signed_in + Duration::from_millis(2100)).into()).await;
    let check = harness
        .check("GET", "/api/registry/records", Some(&staff.cookie))
        .await;
    assert_eq!(check.status, StatusCode::UNAUTHORIZED, "{}", check.body);
    assert_eq!(check.json()["code"], "session.expired");
    assert_eq!(check.header("authorization"), None);
    let me = harness.get("/session/me", Some(&staff.cookie)).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// Whether a connection waits for the renewal lock of the one stored
/// session: the advisory lock whose key is the first eight bytes of its
/// session key.
async fn renewal_lock_awaited(schema: &StoreSchema) -> bool {
    schema
        .client()
        .await
        .query_one(
            "SELECT count(*) FROM pg_locks l, sessions s \
             WHERE l.locktype = 'advisory' AND NOT l.granted AND l.objsubid = 1 \
             AND lpad(to_hex(l.classid::text::bigint), 8, '0') \
                 || lpad(to_hex(l.objid::text::bigint), 8, '0') \
                 = encode(substring(s.session_key FROM 1 FOR 8), 'hex')",
            &[],
        )
        .await
        .expect("read the locks")
        .get::<_, i64>(0)
        > 0
}

/// Two checks on one session whose token has expired, with the issuer's
/// answer held. One holds the renewal lock and asks the issuer, the other
/// waits its turn inside the replica, with no connection waiting for the lock
/// in the database, and both attach the one renewed token.
#[tokio::test]
async fn two_checks_on_an_expired_token_make_one_refresh() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    harness.issuer.set_access_lifetime(1);
    let signed = harness.sign_in("/apply/", "person-waiting").await;
    harness.issuer.set_access_lifetime(600);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    harness.issuer.hold_refresh_answers();
    let check = || harness.check("GET", "/api/registry/records", Some(&signed.cookie));
    let release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while harness.issuer.refresh_calls() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("one check renews");
        // Time for the other check to reach the renewal and wait.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !renewal_lock_awaited(&schema).await,
            "the waiting check holds no connection in the database"
        );
        harness.issuer.release_refresh_answers();
    };
    let (first, second, ()) = tokio::join!(check(), check(), release);
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert_eq!(harness.issuer.refresh_calls(), 1, "one refresh");
    assert_eq!(bearer(&first), bearer(&second), "the one renewed token");
    assert_eq!(harness.issuer.live_families(), 1);
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// A sign-out while a
/// renewal waits on the issuer ends the session at once. The renewal finds
/// nobody to keep the rotated refresh token, so it is revoked and the family
/// ends.
#[tokio::test]
async fn a_sign_out_during_a_renewal_revokes_the_rotated_token() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    harness.issuer.set_access_lifetime(2);
    let signed = harness
        .sign_in("/apply/", "person-leaving-mid-renewal")
        .await;
    harness.issuer.wait_live_families(1).await;
    // The renewal window opens at half the lifetime.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    harness.issuer.hold_refresh_answers();
    let renewal = harness.check("GET", "/api/registry/records", Some(&signed.cookie));
    let sign_out = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while harness.issuer.refresh_calls() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the renewal reached the issuer");
        let out = harness
            .sign_out(Some(&signed.cookie), &[("origin", harness.public.as_str())])
            .await;
        assert_eq!(out.status, StatusCode::SEE_OTHER);
        assert_eq!(stored_sessions(&schema).await, 0, "signed out at once");
        harness.issuer.release_refresh_answers();
    };
    let _ = tokio::join!(renewal, sign_out);
    // The issuer ignores the spent token. Only the rotated one, which the
    // renewal finds nobody to keep, ends the family.
    harness.issuer.wait_live_families(0).await;
    assert_eq!(stored_sessions(&schema).await, 0);
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// The browser comes back to
/// a two-hop sign-in whose row is past its deadline. The callback is
/// refused, the row is taken, and the first hop's refresh token is revoked.
#[tokio::test]
async fn a_callback_to_an_expired_sign_in_revokes_its_first_hop() {
    let begun = Instant::now();
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started(&schema).await;
    let started = harness.start_sign_in("/staff/").await;
    let flow = started.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
    let callback = harness.authorize_as(started.location(), "staff-late").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND, "{}", second.body);
    let flow = second
        .cookie_pair(FLOW_COOKIE)
        .expect("the next flow cookie");
    let callback = harness.authorize_as(second.location(), "staff-late").await;
    assert_eq!(harness.issuer.live_families(), 1);

    move_deadlines(&schema, "pending_sign_ins", "-1 second").await;
    let late = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST, "{}", late.body);
    assert_eq!(late.set_cookie(SESSION_COOKIE), None);
    assert!(schema.rows().await.is_empty(), "the row is taken");
    assert!(
        begun.elapsed() < Duration::from_secs(15),
        "taken before the reaper's second sweep"
    );
    harness.issuer.wait_live_families(0).await;
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

async fn reviewing(schema: &Arc<StoreSchema>, journal: &AuditSink) -> Harness {
    Harness::start_with(Options {
        source_reads: true,
        store: Some(schema.clone()),
        audit_sink: Some(journal.clone()),
        ..Options::default()
    })
    .await
}

/// The Casework bearer a staff page's module check hands over for `cookie`:
/// the one the review door finds the session by.
async fn casework_bearer(harness: &Harness, cookie: &str) -> String {
    let check = page(
        harness
            .http
            .get(format!(
                "{}/check/api/casework/v1/review-tasks",
                harness.check
            ))
            .header("cookie", cookie)
            .header("registry-client", "page")
            .send()
            .await
            .expect("answer"),
    )
    .await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.body);
    check
        .header("authorization")
        .expect("a Casework bearer")
        .to_owned()
}

/// The review door's answer to Casework presenting `casework` for a read of
/// the registry.
async fn review_swap(harness: &Harness, casework: &str) -> Page {
    let review = harness.review.as_deref().expect("a review listener");
    page(
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .header("authorization", casework)
            .send()
            .await
            .expect("answer"),
    )
    .await
}

/// The records of the review door's journal responses, in order.
fn source_swaps(journal: &AuditSink) -> Vec<Value> {
    journal
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a journal line"))
        .filter(|entry| entry["phase"] == "response" && entry["record"]["action"] == "source-swap")
        .map(|entry| entry["record"].clone())
        .collect()
}

/// How many statements `relay` had executed since it was last read when
/// `journal` is next written.
fn executed_at_next_write(journal: &AuditSink, relay: &Relay) -> Arc<Mutex<Option<usize>>> {
    let (executed, seen) = (relay.executed.clone(), Arc::new(Mutex::new(None)));
    let mark = seen.clone();
    journal.on_next_write(move || {
        *mark.lock().expect("lock") = Some(executed.lock().expect("lock").len());
    });
    seen
}

/// Section 4 and Amendment 2 A1 of the store ruling, on PostgreSQL. A review
/// swap reads through the bearer index once before its audit and once after
/// it, each read one statement in one round trip, prepares included. A swap
/// that renews the source grant reads through the index once more after the
/// renewal (R7), and the renewal's own statements come between the first
/// review read and that one.
#[tokio::test]
async fn a_review_swap_reads_the_store_before_and_after_its_audit_only() {
    let begun = Instant::now();
    let server = StoreSchema::create().await;
    let relay = Relay::start(server.server()).await;
    let schema = Arc::new(server.with_relay(relay.address));
    let journal = AuditSink::default();
    let harness = reviewing(&schema, &journal).await;
    let plain = harness.sign_in("/staff/", "reviewer-plain").await;
    let plain = casework_bearer(&harness, &plain.cookie).await;
    // The first hop's grant is the source grant. Issued for two seconds, it is
    // due for renewal after one. The Casework grant of the second hop is not.
    harness.issuer.set_access_lifetime(2);
    let first = harness.start_sign_in("/staff/").await;
    let flow = first.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
    let callback = harness
        .authorize_as(first.location(), "reviewer-renewing")
        .await;
    let second = harness.callback(&callback, Some(&flow)).await;
    let due = Instant::now() + Duration::from_millis(1100);
    harness.issuer.set_access_lifetime(600);
    assert_eq!(second.status, StatusCode::FOUND, "{}", second.body);
    let flow = second.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
    let callback = harness
        .authorize_as(second.location(), "reviewer-renewing")
        .await;
    let signed = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let renewing = signed
        .cookie_pair(SESSION_COOKIE)
        .expect("a session cookie");
    let renewing = casework_bearer(&harness, &renewing).await;

    relay.settle(Duration::from_millis(300)).await;
    let audited = executed_at_next_write(&journal, &relay);
    let allowed = review_swap(&harness, &plain).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    let executed = relay.executed();
    assert_eq!(relay.take(), (2, 2), "a review swap");
    assert_eq!(*audited.lock().expect("lock"), Some(1), "{executed:?}");
    assert!(
        executed.iter().all(|statement| is_review_read(statement)),
        "{executed:?}"
    );

    relay.settle(Duration::from_millis(300)).await;
    tokio::time::sleep_until(due.into()).await;
    let refreshed = harness.issuer.refresh_calls();
    let audited = executed_at_next_write(&journal, &relay);
    let renewed = review_swap(&harness, &renewing).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    assert_eq!(audience_of(bearer(&renewed)), PERSON_AUDIENCE);
    assert_eq!(harness.issuer.refresh_calls(), refreshed + 1, "one renewal");
    let executed = relay.executed();
    relay.take();
    let at = audited.lock().expect("lock").expect("the swap was audited");
    let (before, after) = executed.split_at(at);
    assert!(
        after.len() == 1 && is_review_read(&after[0]),
        "one review read after the audit: {executed:?}"
    );
    let [read, renewal @ .., reread] = before else {
        panic!("a review read, the renewal and a review read: {executed:?}");
    };
    assert!(
        is_review_read(read) && is_review_read(reread),
        "{executed:?}"
    );
    assert!(
        !renewal.iter().any(|statement| is_review_read(statement)),
        "{executed:?}"
    );
    assert!(
        renewal
            .iter()
            .any(|statement| statement.contains("advisory_xact_lock")),
        "the renewal holds its lock: {executed:?}"
    );
    assert!(
        begun.elapsed() < Duration::from_secs(15),
        "counted before the reaper's second sweep"
    );
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// The review door on PostgreSQL swaps nothing for a bearer the session
/// does not hold: the reply carries no credential and the journal records no
/// swap that went through.
#[tokio::test]
async fn a_review_bearer_its_session_does_not_hold_is_refused_at_the_review_door() {
    let schema = Arc::new(StoreSchema::create().await);
    let journal = AuditSink::default();
    let harness = reviewing(&schema, &journal).await;
    let staff = harness.sign_in("/staff/", "reviewer-held").await;
    let held = casework_bearer(&harness, &staff.cookie).await;

    let unheld = "synthetic-review-access-unheld";
    let digest: [u8; 32] = sha2::Sha256::digest(unheld.as_bytes()).into();
    let added = schema
        .client()
        .await
        .execute(
            "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
             SELECT $1, session_key, statement_timestamp() + interval '10 minutes' \
             FROM sessions",
            &[&digest.as_slice()],
        )
        .await
        .expect("add an index entry");
    assert_eq!(added, 1);

    let refused = review_swap(&harness, &format!("Bearer {unheld}")).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.header("authorization"), None);
    let swaps = source_swaps(&journal);
    assert!(
        swaps.iter().all(|swap| swap["outcome"] != "ok"),
        "{swaps:?}"
    );

    // The bearer the session holds still swaps.
    let allowed = review_swap(&harness, &held).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    assert_eq!(audience_of(bearer(&allowed)), PERSON_AUDIENCE);
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}

/// The review door of section 8 on PostgreSQL. With the database out of
/// reach, a review swap answers `503 session.unavailable`, hands over no
/// credential and is journaled as unavailable. Once the database is back,
/// the same bearer is swapped.
#[tokio::test]
async fn a_review_swap_answers_unavailable_while_the_database_is_out_and_recovers() {
    let server = StoreSchema::create().await;
    let relay = Relay::start(server.server()).await;
    let schema = Arc::new(server.with_relay(relay.address));
    let journal = AuditSink::default();
    let harness = reviewing(&schema, &journal).await;
    let staff = harness.sign_in("/staff/", "reviewer-outage").await;
    let casework = casework_bearer(&harness, &staff.cookie).await;

    relay.cut();
    unavailable(&review_swap(&harness, &casework).await, "review swap");
    let swaps = source_swaps(&journal);
    assert_eq!(swaps.len(), 1, "{swaps:?}");
    assert_eq!(swaps[0]["outcome"], "unavailable");
    assert_eq!(swaps[0]["reason"], "unavailable");

    relay.reopen();
    let allowed = review_swap(&harness, &casework).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    assert_eq!(audience_of(bearer(&allowed)), PERSON_AUDIENCE);
    let swaps = source_swaps(&journal);
    assert_eq!(swaps.len(), 2, "{swaps:?}");
    assert_eq!(swaps[1]["outcome"], "ok");
    Arc::into_inner(schema)
        .expect("the harness is done with the schema")
        .drop_schema()
        .await;
}
