// SPDX-License-Identifier: Apache-2.0
//! Session over its PostgreSQL store, against the disposable test server
//! `SESSION_TEST_DATABASE_URL` names: restarts, a database outage, failed
//! commits, and what one check costs.

#![cfg(feature = "postgres-test")]

mod support;

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::Value;
use support::{
    acting_for_json, assert_not_stored, browser, page, AuditSink, Harness, Options, Page,
    StoreSchema, PERSON_AUDIENCE, SESSION_COOKIE,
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

/// The browser leaves for the issuer from one process and comes back to
/// another. The sign-in in progress is kept, sealed, between the two.
#[tokio::test]
async fn a_sign_in_in_progress_survives_a_restart_between_two_hops() {
    let schema = Arc::new(StoreSchema::create().await);
    let harness = started_before_restarts(&schema).await;
    let started = harness.start_sign_in("/apply/form").await;
    assert_eq!(started.status, StatusCode::FOUND);
    let flow = started
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let location = started.location().to_owned();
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
    assert_not_stored(&rows, "return path", "/apply/form");
    let (_, flow_value) = flow.split_once('=').expect("a cookie pair");
    assert_not_stored(&rows, "flow cookie", flow_value);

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
    assert_eq!(finished.continue_path().as_deref(), Some("/apply/form"));
    let cookie = finished
        .cookie_pair(SESSION_COOKIE)
        .expect("a session cookie");
    let me = get(
        &browser(),
        format!("{}/session/me", harness.public),
        &cookie,
    )
    .await;
    assert_eq!(me.status, StatusCode::OK);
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

/// A TCP relay between Session and the test server. It counts the
/// statements Session sends and the round trips they take, and can cut
/// every connection and refuse new ones, as a network outage would.
struct Relay {
    address: SocketAddr,
    statements: Arc<AtomicU64>,
    round_trips: Arc<AtomicU64>,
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
            open: Arc::new(AtomicBool::new(true)),
            cut: watch::channel(0).0,
        };
        let (statements, round_trips, open, cut) = (
            relay.statements.clone(),
            relay.round_trips.clone(),
            relay.open.clone(),
            relay.cut.clone(),
        );
        tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                if !open.load(Ordering::Acquire) {
                    continue;
                }
                let (statements, round_trips) = (statements.clone(), round_trips.clone());
                let mut cut = cut.subscribe();
                tokio::spawn(async move {
                    let Ok(outbound) = TcpStream::connect(server).await else {
                        return;
                    };
                    let (mut from_session, mut to_session) = inbound.into_split();
                    let (mut from_server, mut to_server) = outbound.into_split();
                    tokio::select! {
                        _ = count(&mut from_session, &mut to_server, &statements, &round_trips) => {}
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

    /// Waits until Session has sent nothing for `quiet`.
    async fn settle(&self, quiet: Duration) {
        loop {
            self.take();
            tokio::time::sleep(quiet).await;
            if self.take() == (0, 0) {
                return;
            }
        }
    }
}

/// Forwards what Session sends, counting a simple query as one statement
/// and one round trip, an `Execute` as one statement and a `Sync` as one
/// round trip.
async fn count(
    from: &mut OwnedReadHalf,
    to: &mut OwnedWriteHalf,
    statements: &AtomicU64,
    round_trips: &AtomicU64,
) -> std::io::Result<()> {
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
                statements.fetch_add(1, Ordering::AcqRel);
                round_trips.fetch_add(1, Ordering::AcqRel);
            }
            b'E' => {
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
