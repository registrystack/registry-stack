// SPDX-License-Identifier: Apache-2.0
//! Disposable private listeners only. An explicit local interface selection
//! and a freshly issued certificate for it are prerequisites to network tests.
use super::*;
use crate::{
    binding::Context,
    caller::tokens::{FLOW, OTHER, RENEWED},
    external::direct::{build, Direct},
    proxy_tests::{observed, Answer::Open, Page},
};
use registry_flow::{Acceptance, Binding, Invocation, Kind, Mode, Observation, Owner, Package};
use registry_flow_core::{external::Effect, Occurrence, Protection};
use registry_platform_config::{sha256_uri, SecretProvider, SecretResolver};
use registry_platform_httputil::{self as http, TokenProvider};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(4);
pub(in crate::external) const LOCAL: &str = "FLOW_TEST_EXTERNAL_IP";

#[derive(Default)]
pub(in crate::external) struct Credential(AtomicU8);
impl Credential {
    fn fixture_value(&self) -> Result<&'static str, http::TokenError> {
        match self.0.load(Ordering::SeqCst) {
            0 => Ok("synthetic-one"),
            1 => Ok("synthetic-two"),
            3 => Ok(FLOW),
            4 => Ok(RENEWED),
            5 => Ok(OTHER),
            _ => Err(http::TokenError::Invalid {
                reason: "access revoked",
            }),
        }
    }
}

#[async_trait::async_trait]
impl TokenProvider for Credential {
    async fn bearer_token(&self) -> Result<http::BearerToken, http::TokenError> {
        if self.0.load(Ordering::SeqCst) == 6 {
            return std::future::pending().await;
        }
        http::BearerToken::new(self.fixture_value()?)
    }
}

pub(in crate::external) fn root() -> PathBuf {
    std::env::var_os("FLOW_TEST_EXTERNAL_TLS")
        .expect("disposable test CA directory required")
        .into()
}
pub(in crate::external) fn tls() -> TlsAcceptor {
    let _ = http::try_reqwest_client_builder().unwrap();
    let cert = CertificateDer::from_pem_file(root().join("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(root().join("server.key")).unwrap();
    let server = ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    TlsAcceptor::from(Arc::new(server))
}

pub(in crate::external) async fn listener(name: &str) -> TcpListener {
    let ip: IpAddr = std::env::var(name)
        .expect("select a disposable local private interface")
        .parse()
        .unwrap();
    assert!(ip.is_ipv4() && http::loopback::private_address_eligible(ip));
    TcpListener::bind((ip, 0)).await.unwrap()
}

fn allow(policy: &mut Value, local: &[&TcpListener]) {
    let cidrs = local
        .iter()
        .map(|l| format!("{}/32", l.local_addr().unwrap().ip()))
        .collect::<std::collections::BTreeSet<_>>();
    policy["allowedPrivateCidrs"] = json!(cidrs);
}

struct Fixture {
    owner: Arc<Direct>,
    request: Invocation,
    token: Arc<Credential>,
}

fn fixture(
    spec: Value,
    config: Value,
    origin: Option<String>,
    named: bool,
    values: Value,
) -> registry_flow::Result<Fixture> {
    let request: HttpRequest = serde_json::from_value(spec)?;
    let trust = config.get("caBundleRef").is_some();
    let config: Config = serde_json::from_value(config)?;
    let mut outputs = request.validate().unwrap();
    if named && request.effect == Effect::Write && outputs.contains_key("visit") {
        outputs.get_mut("visit").unwrap().basis = registry_flow_core::Basis::Confirmed;
    }
    let mut op: Operation = serde_json::from_value(
        json!({"activity":if named{"call-external"}else{"http-request"},
        "http":registry_flow_core::external::Http::Direct(Box::new(request.mapping())),"recipient":"district","purpose":"check","inputs":request.inputs,
        "outputs":outputs,"origins":{},"recovery":request.recovery}),
    )?;
    // Use a checked project's real process and step shape. The direct variant
    // and binding below are isolated from the shared installation loader.
    let mut plan = registry_flow_core::load("../../products/flow/examples/renewal")
        .unwrap()
        .plan;
    let mut process = plan.processes["renewal"].clone();
    let mut step = process.steps["read"].clone();
    step.reference = format!("{}.direct", request.connection.as_str());
    step.settings = op.settings.clone();
    let binding = Binding {
        destination: "outside.service".into(),
        audience: "urn:recipient".into(),
        role: "licensing-worker".into(),
        kind: if request.effect == Effect::Read {
            Kind::Read
        } else {
            Kind::Other
        },
        owner_expiry: false,
        maximum_attempts: request.recovery.maximum_attempts.get() as i16,
        retry_delay_seconds: 1,
        attempt_timeout_milliseconds: 2_000,
        recovery_seconds: 15,
        receipt_seconds: 60,
        business_uniqueness: request.recovery.protection == Protection::BusinessKey,
    };
    let mut package = Package {
        institution: "test".into(),
        project: "renewal".into(),
        version: "1".into(),
        package_digest: sha256_uri(b"synthetic"),
        bytes: b"synthetic".to_vec(),
        bindings: [(step.reference.clone(), binding.clone())].into(),
    };
    let mut connections = std::collections::BTreeMap::new();
    if request.inputs.contains_key("file") {
        let mut source = step.clone();
        source.id = "store".into();
        source.reference = "archive.store".into();
        let mut provider = plan.contracts.values().next().unwrap().clone();
        let mut operation = op.clone();
        operation.activity = registry_flow_core::Activity::StoreDocument;
        operation.http = None;
        operation.outputs = serde_json::from_value(
            json!({"version":{"type":"reference","basis":"confirmed","on":["ready"]}}),
        )?;
        provider.operations.insert("store".into(), vec![operation]);
        plan.contracts.insert("archive".into(), provider);
        process.steps.insert("store".into(), source);
        op.origins.insert(
            "file".into(),
            serde_json::from_value(json!({"group":"attachment","field":"version"}))?,
        );
        step.inputs.insert(
            "file".into(),
            registry_flow_core::Mapping::From("store.version".into()),
        );
        step.roles
            .insert("attachment".into(), "store.version".into());
        let storage = Binding {
            destination: "store.archive".into(),
            ..binding.clone()
        };
        package
            .bindings
            .insert("archive.store".into(), storage.clone());
        connections.insert(
            "archive.store".into(),
            crate::binding::Connection {
                binding: storage,
                profile: "documents".into(),
                token: Arc::new(Credential::default()),
                endpoint: url::Url::parse("https://unused.invalid/").unwrap(),
            },
        );
    }
    let token = Arc::new(Credential::default());
    let resolver = if trust {
        SecretResolver::new([SecretProvider::File], root()).unwrap()
    } else {
        SecretResolver::disabled()
    };
    let owner = Arc::new(build(
        &config,
        &package,
        Context {
            plan: &plan,
            process: &process,
            step: &step,
            operation: &op,
            binding: &binding,
            profile: "direct".to_owned(),
            endpoint: origin.as_deref().map(|u| url::Url::parse(u).unwrap()),
            token: config
                .protected()
                .then(|| token.clone() as Arc<dyn TokenProvider>),
            peer: PeerPolicy::RefuseDevelopmentPeer,
            database: None,
            proposed: true,
            resolver: Arc::new(resolver),
            connections: &connections,
        },
    )?);
    let run = Uuid::new_v4();
    let occurrence = Occurrence {
        run: run.to_string(),
        scope: vec![],
        step: step.id.clone(),
    };
    let request = Invocation {
        run,
        step: step.id.clone(),
        operation: step.reference.clone(),
        operation_key: occurrence
            .effect(
                &package.institution,
                &package.project,
                &step.reference,
                &binding.destination,
                "business",
            )
            .unwrap(),
        destination: binding.destination,
        audience: binding.audience,
        service_role: binding.role,
        binding_revision: package.binding_revision()?,
        call: json!({"step":step.id,"operation":step.reference,"values":values}),
        protected: json!({"step":step.id,"process":process.id,"procedure":process.id,"occurrence":occurrence,"other":"withheld"}),
        deadline_seconds: None,
    };
    Ok(Fixture {
        owner,
        request,
        token,
    })
}

impl Fixture {
    async fn prepare(&mut self) {
        assert!(self.owner.permits(&self.request).await);
        self.request.protected["prepared"] =
            self.owner.prepare(&self.request).await.unwrap().unwrap();
        self.request.protected["dispatchAttempt"] = json!(1);
        assert!(self.owner.permits(&self.request).await);
    }
    async fn dispatch(&self) -> Observation {
        self.owner
            .observe(&self.request, Mode::Dispatch, None)
            .await
    }
}

pub(in crate::external) struct Packet {
    head: String,
    body: Vec<u8>,
}
impl Packet {
    pub(in crate::external) fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }
    pub(in crate::external) fn request(&self, method: &str, path: &str) {
        assert!(self
            .head
            .starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
        assert!(self.header("cookie").is_none() && !self.head.contains("withheld"));
    }
}
pub(in crate::external) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    reply: Option<&str>,
) -> Packet {
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        assert!(raw.len() < 32768);
        raw.push(stream.read_u8().await.unwrap());
    }
    let mut packet = Packet {
        head: String::from_utf8(raw).unwrap(),
        body: vec![],
    };
    let size = packet
        .header("content-length")
        .unwrap_or("0")
        .parse::<usize>()
        .unwrap();
    assert!(size <= 1048576);
    packet.body.resize(size, 0);
    stream.read_exact(&mut packet.body).await.unwrap();
    if let Some(reply) = reply {
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    }
    packet
}
fn reply(status: u16, value: Value) -> String {
    let data = value.to_string();
    format!("HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",data.len())
}
async fn exchange(
    f: &Fixture,
    listener: &TcpListener,
    https: bool,
    mode: Mode,
    accepted: Option<&Acceptance>,
    reply: Option<String>,
) -> (Observation, Packet) {
    let peer = async {
        let (stream, _) = listener.accept().await.unwrap();
        if https {
            serve(tls().accept(stream).await.unwrap(), reply.as_deref()).await
        } else {
            serve(stream, reply.as_deref()).await
        }
    };
    let (observed, packet) = tokio::join!(
        f.owner.observe(&f.request, mode, accepted),
        timeout(WAIT, peer)
    );
    let packet = packet.expect("expected a single real request");
    assert!(timeout(Duration::from_millis(15), listener.accept())
        .await
        .is_err());
    (observed, packet)
}

#[tokio::test]
async fn refused_before_network_for_unapproved_peers_bindings_and_limits() {
    let mut disabled = policy();
    disabled["enabled"] = json!(false);
    assert!(fixture(dynamic(), disabled, None, false, json!({})).is_err());
    for destination in [
        "http://localhost/",
        "http://127.0.0.1/",
        "http://169.254.169.254/",
        "http://100.100.100.200/",
        "http://224.0.0.1/",
        "http://10.20.31.4/",
        "http://[::1]/",
        "http://[::ffff:10.20.30.5]/",
        "http://[64:ff9b::a14:1e05]/",
        "http://10.20.30.5:0/",
        "http://actor@10.20.30.5/",
        "http://10.20.30.5/#token",
        "https://10.20.30.5/",
        "ftp://10.20.30.5/",
    ] {
        let f = fixture(
            dynamic(),
            policy(),
            None,
            false,
            json!({"link":destination}),
        )
        .unwrap();
        assert!(!f.owner.permits(&f.request).await);
    }
    for (field, limit) in [
        ("maximumResponseBytes", 257),
        ("maximumRequestBytes", 8193),
        ("maximumRedirects", 1),
        ("maximumRequestsPerMinute", 61),
        ("connectTimeoutMilliseconds", 501),
        ("attemptTimeoutMilliseconds", 2001),
    ] {
        let mut v = dynamic();
        v["limits"] = json!({(field):limit});
        assert!(
            fixture(v, policy(), None, false, json!({})).is_err(),
            "{field}"
        );
    }
    let mut f = fixture(
        dynamic(),
        policy(),
        None,
        false,
        json!({"link":"http://10.20.30.5/"}),
    )
    .unwrap();
    f.prepare().await;
    for field in [
        "operationKey",
        "bindingRevision",
        "step",
        "operation",
        "destination",
        "serviceRole",
        "audience",
    ] {
        let mut v = json!(f.request);
        v[field] = json!("changed");
        assert!(!f.owner.permits(&serde_json::from_value(v).unwrap()).await);
    }
    f.request.call["values"]["link"] = json!("http://10.20.30.6/");
    assert!(!f.owner.permits(&f.request).await);
    assert!(matches!(f.dispatch().await, Observation::Denied));
}

fn named_booking_grant() -> Value {
    let mut grant = booking_grant();
    grant["verifiedFields"] = json!(["visit"]);
    grant
}

#[test]
fn a_named_booking_cannot_confirm_a_visit_without_the_grant() {
    assert!(matches!(
        fixture(
            booking(),
            booking_grant(),
            Some("https://10.20.30.5".into()),
            true,
            json!({"applicationRef":"case"}),
        ),
        Err(registry_flow::Error::Incompatible)
    ));
}

/// A write that Flow can look up believes only an answer with its key. Any other
/// write and a plain read believe only the approved form.
#[tokio::test]
async fn a_page_of_something_in_front_of_a_partner_decides_nothing() {
    let mut booking = fixture(
        booking(),
        named_booking_grant(),
        Some("https://10.20.30.5".into()),
        true,
        json!({"applicationRef":"case"}),
    )
    .unwrap();
    booking.prepare().await;
    let (spec, config) = manual();
    let origin = Some("http://10.20.30.5".into());
    let values = json!({"item":"a","verb":"PATCH"});
    let mut manual = fixture(spec, config, origin, false, values).unwrap();
    manual.prepare().await;
    let mut spec = dynamic();
    spec["responses"]["404"] =
        json!({"status":"absent","when":{"pointer":"/code","equals":"unknown"}});
    let link = json!({"link":"http://10.20.30.5/"});
    let mut read = fixture(spec, policy(), None, false, link).unwrap();
    read.prepare().await;
    for (name, status, page) in pages() {
        for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
            let page = received(status, page.clone()).await;
            let seen = booking.owner.answered(&booking.request, mode, page).await;
            assert_eq!(observed(seen), Open, "write: {name}");
        }
        let manual_response = received(status, page.clone()).await;
        let seen = manual
            .owner
            .answered(&manual.request, Mode::Dispatch, manual_response)
            .await;
        assert_eq!(observed(seen), Open, "manual write: {name}");
        let page = received(status, page).await;
        let seen = read.owner.answered(&read.request, Mode::Dispatch, page);
        let (seen, sign_in) = crate::judged(seen).await;
        // An encoded page is not read at all, so it is no refusal either.
        if matches!(status, 401 | 403) && !name.ends_with("gzip") {
            assert!(matches!(seen, Observation::Denied), "read: {name}");
            assert_eq!(sign_in, status == 401, "read: {name}");
        } else {
            assert_eq!(observed(seen), Open, "read: {name}");
        }
    }
}

/// Such a partner says a refusal with the key too, like everything else.
#[tokio::test]
async fn a_partner_refuses_a_write_only_with_its_key() {
    let mut f = fixture(
        booking(),
        named_booking_grant(),
        Some("https://10.20.30.5".into()),
        true,
        json!({"applicationRef":"case"}),
    )
    .unwrap();
    f.prepare().await;
    let body = json!({"requestKey":f.request.operation_key,"code":"signed-out"});
    for status in [401, 403] {
        let refusal = received(status, Page::json(&body)).await;
        let seen = f.owner.answered(&f.request, Mode::Dispatch, refusal);
        let (seen, sign_in) = crate::judged(seen).await;
        assert!(matches!(seen, Observation::Denied), "{status}");
        assert_eq!(sign_in, status == 401);
    }
}

#[tokio::test]
#[ignore = "set FLOW_TEST_EXTERNAL_IP and FLOW_TEST_SECOND_IP to local disposable private interfaces"]
async fn two_unregistered_dynamic_peers_and_exact_response_fields() {
    let first = listener(LOCAL).await;
    let second = listener("FLOW_TEST_SECOND_IP").await;
    let mut policy = policy();
    allow(&mut policy, &[&first, &second]);
    let mut spec = dynamic();
    spec["responses"]["200"]["fields"]["httpStatus"] = json!({"type":"integer"});
    spec["responses"]["200"]["fields"]["tag"] =
        json!({"type":"string","header":"ETag","maximumLength":8,"optional":true});
    let mut f = fixture(spec, policy, None, false, json!({})).unwrap();
    f.token.0.store(2, Ordering::SeqCst); // No credential allowed or acquired.
    for l in [&first, &second] {
        let run = Uuid::new_v4();
        let occurrence = Occurrence {
            run: run.to_string(),
            step: f.request.step.clone(),
            scope: vec![],
        };
        f.request.run = run;
        f.request.operation_key = occurrence
            .effect(
                "test",
                "renewal",
                &f.request.operation,
                &f.request.destination,
                "business",
            )
            .unwrap();
        f.request.protected["occurrence"] = json!(occurrence);
        f.request
            .protected
            .as_object_mut()
            .unwrap()
            .remove("prepared");
        f.request.call["values"]["link"] = json!(format!(
            "http://{}/approved?item=1",
            l.local_addr().unwrap()
        ));
        f.prepare().await;
        let response = reply(200, json!({"name":"approved","extra":"private"})).replace(
            "Connection:",
            "ETag: v1\r\nSet-Cookie: excluded\r\nConnection:",
        );
        let (observed, wire) = exchange(&f, l, false, Mode::Dispatch, None, Some(response)).await;
        wire.request("GET", "/approved?item=1");
        assert!(
            wire.header("accept") == Some("application/json")
                && wire.header("authorization").is_none()
        );
        let Observation::Confirmed {
            output, evidence, ..
        } = observed
        else {
            panic!("missing checked result")
        };
        assert!(output == json!({"status":"ok","name":"approved","httpStatus":200,"tag":"v1"}));
        for text in ["approved", "private", "excluded", "item=1"] {
            assert!(!evidence.to_string().contains(text));
        }
    }
    let (observed, _) = exchange(
        &f,
        &second,
        false,
        Mode::Dispatch,
        None,
        Some(reply(202, json!({"extra":"private"}))),
    )
    .await;
    assert!(
        matches!(observed,Observation::Confirmed{output,..} if output==json!({"status":"received"}))
    );
}

async fn protected_booking(l: &TcpListener, wait: bool) -> Fixture {
    protected_booking_for(l, wait, booking()).await
}

async fn protected_booking_for(l: &TcpListener, wait: bool, spec: Value) -> Fixture {
    let mut policy = named_booking_grant();
    policy["caBundleRef"] = json!("secret:file/ca.pem");
    policy["maximumResponseBytes"] = json!(2048);
    if wait {
        policy["protocol"]["acceptanceSeconds"] = json!(15);
    }
    allow(&mut policy, &[l]);
    let mut f = fixture(
        spec,
        policy,
        Some(format!("https://{}", l.local_addr().unwrap())),
        true,
        json!({"applicationRef":"case"}),
    )
    .unwrap();
    f.prepare().await;
    f
}

fn confirmed(observed: Observation) {
    let Observation::Confirmed {
        output, evidence, ..
    } = observed
    else {
        panic!("missing authenticated outcome")
    };
    assert!(output == json!({"status":"booked","visit":"confirmed"}));
    assert!(evidence.get("requestDigest").is_some() && evidence.get("responseDigest").is_some());
    for text in ["case", "confirmed", "Bearer", "visits", "synthetic"] {
        assert!(!evidence.to_string().contains(text));
    }
}

// A disposable peer with a real by-key ledger. The first accepted write can
// lose its response and the first read can miss it. Only a settlement can
// make a key unusable by a late delivery.
#[derive(Default)]
struct Partner {
    recorded: std::collections::BTreeMap<String, Option<String>>,
    mutations: usize,
    miss: bool,
    drop_send: bool,
}
impl Partner {
    fn book(&mut self, key: &str, digest: &str) -> u16 {
        if let Some(previous) = self.recorded.get(key) {
            return if previous.is_none() { 410 } else { 409 };
        }
        self.recorded
            .insert(key.to_owned(), Some(digest.to_owned()));
        self.mutations += 1;
        201
    }

    async fn attempt(&mut self, f: &Fixture, listener: &TcpListener, mode: Mode) -> Observation {
        let key = &f.request.operation_key;
        let digest = f.request.protected["prepared"]["requestDigest"]
            .as_str()
            .unwrap();
        let operation = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tls().accept(socket).await.unwrap();
            let packet = serve(&mut socket, None).await;
            let auth = format!("Bearer {}", f.token.fixture_value().unwrap());
            assert!(packet.header("authorization") == Some(auth.as_str()));
            let committed = json!({"requestKey":key,"id":"confirmed"});
            let response = match mode {
                Mode::Dispatch => {
                    packet.request("POST", "/visits");
                    assert!(packet.header("x-flow-request-digest") == Some(digest));
                    assert!(packet.header("content-type") == Some("application/json"));
                    assert!(
                        serde_json::from_slice::<Value>(&packet.body).unwrap()
                            == json!({"application":"case","requestKey":key})
                    );
                    let status = self.book(key, digest);
                    if std::mem::take(&mut self.drop_send) {
                        return;
                    }
                    reply(
                        status,
                        if status == 201 {
                            committed
                        } else {
                            json!({"requestKey":key,"code":"slot_taken"})
                        },
                    )
                }
                Mode::Lookup => {
                    packet.request("GET", &format!("/visits/by-request/{key}"));
                    assert!(packet.body.is_empty());
                    if std::mem::take(&mut self.miss) || !self.recorded.contains_key(key) {
                        reply(404, json!({"requestKey":key}))
                    } else {
                        reply(200, committed)
                    }
                }
                Mode::Close => {
                    packet.request("POST", &format!("/visits/by-request/{key}/settle"));
                    assert!(
                        serde_json::from_slice::<Value>(&packet.body).unwrap()
                            == json!({"requestKey":key,"requestDigest":digest})
                    );
                    if let Some(stored) = self.recorded.entry(key.clone()).or_default() {
                        assert!(stored == digest);
                        reply(200, committed)
                    } else {
                        reply(
                            410,
                            json!({"requestKey":key,"requestDigest":digest,"code":"key_retired"}),
                        )
                    }
                }
                _ => unreachable!(),
            };
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let (observation, server) = tokio::join!(
            f.owner.observe(&f.request, mode, None),
            timeout(WAIT, operation)
        );
        server.expect("expected exactly one exchange");
        assert!(timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err());
        observation
    }
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn protected_booking_rotates_credentials_and_settles_without_replay() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    let mut partner = Partner::default();
    confirmed(partner.attempt(&f, &l, Mode::Dispatch).await);
    f.token.0.store(1, Ordering::SeqCst);
    confirmed(partner.attempt(&f, &l, Mode::Lookup).await);
    confirmed(partner.attempt(&f, &l, Mode::Close).await);
    assert_eq!(partner.mutations, 1);
    f.token.0.store(2, Ordering::SeqCst);
    assert!(!f.owner.permits(&f.request).await);
    for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
        assert!(matches!(
            f.owner.observe(&f.request, mode, None).await,
            Observation::Denied
        ));
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

/// The time limit can end a call that still waits for its credential.
#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_call_that_waits_for_its_credential_until_the_limit_was_not_sent() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    f.token.0.store(6, Ordering::SeqCst);
    assert!(matches!(f.dispatch().await, Observation::NotDispatched));
    let asked = f.owner.observe(&f.request, Mode::Lookup, None).await;
    assert!(matches!(asked, Observation::Unknown));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_lost_booking_is_looked_up_only_with_the_account_that_sent_it() {
    let l = listener(LOCAL).await;
    let mut f = protected_booking(&l, false).await;
    f.token.0.store(3, Ordering::SeqCst);
    f.request
        .protected
        .as_object_mut()
        .unwrap()
        .remove("prepared");
    f.prepare().await;
    assert!(f.request.protected["prepared"].get("caller").is_some());
    let mut partner = Partner {
        drop_send: true,
        ..Partner::default()
    };
    assert!(matches!(
        partner.attempt(&f, &l, Mode::Dispatch).await,
        Observation::Unknown
    ));
    // Neither another account nor a token that names nobody asks this partner.
    // It could answer them that it has no such key, or that the key is closed.
    for token in [5, 0] {
        f.token.0.store(token, Ordering::SeqCst);
        assert!(f.owner.permits(&f.request).await);
        for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
            assert!(matches!(
                f.owner.observe(&f.request, mode, None).await,
                Observation::OtherAccount
            ));
        }
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    f.token.0.store(4, Ordering::SeqCst);
    confirmed(partner.attempt(&f, &l, Mode::Lookup).await);
    confirmed(partner.attempt(&f, &l, Mode::Close).await);
    assert_eq!(partner.mutations, 1);
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn lost_reply_then_lookup_miss_and_duplicate_conflict_leave_one_booking() {
    let l = listener(LOCAL).await;
    let mut f = protected_booking(&l, false).await;
    let mut partner = Partner {
        drop_send: true,
        miss: true,
        ..Partner::default()
    };
    assert!(matches!(
        partner.attempt(&f, &l, Mode::Dispatch).await,
        Observation::Unknown
    ));
    assert!(matches!(
        partner.attempt(&f, &l, Mode::Lookup).await,
        Observation::NoReceipt
    ));
    f.request.protected["dispatchAttempt"] = json!(2);
    assert!(matches!(
        partner.attempt(&f, &l, Mode::Dispatch).await,
        Observation::Unknown
    ));
    confirmed(partner.attempt(&f, &l, Mode::Lookup).await);
    assert_eq!(partner.mutations, 1);
    f.request.protected["dispatchAttempt"] = json!(3);
    assert!(matches!(f.dispatch().await, Observation::Denied));
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn an_oversized_answer_to_a_write_or_its_lookup_leaves_the_outcome_unknown() {
    let l = listener(LOCAL).await;
    let mut spec = booking();
    spec["limits"] = json!({"maximumResponseBytes":256});
    let f = protected_booking_for(&l, false, spec).await;
    let key = &f.request.operation_key;
    let receipt = json!({"requestKey":key,"id":"confirmed"});
    let mut large = receipt.clone();
    large["note"] = json!("x".repeat(512));
    for (mode, status) in [(Mode::Dispatch, 201), (Mode::Lookup, 200)] {
        let (result, packet) =
            exchange(&f, &l, true, mode, None, Some(reply(status, large.clone()))).await;
        assert!(matches!(result, Observation::Unknown));
        if mode == Mode::Dispatch {
            packet.request("POST", "/visits");
        } else {
            packet.request("GET", &format!("/visits/by-request/{key}"));
        }
    }
    let (result, packet) =
        exchange(&f, &l, true, Mode::Lookup, None, Some(reply(200, receipt))).await;
    packet.request("GET", &format!("/visits/by-request/{key}"));
    confirmed(result);
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn an_answer_that_does_not_repeat_the_key_decides_nothing() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    let html = |status| {
        let page = "<html>The gateway speaks for itself.</html>";
        let length = page.len();
        format!("HTTP/1.1 {status} Result\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{page}")
    };
    for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
        for status in [200, 201, 404, 409, 410] {
            for page in [
                html(status),
                reply(status, json!({})),
                reply(
                    status,
                    json!({"message":"no Route matched with those values"}),
                ),
            ] {
                let (observed, _) = exchange(&f, &l, true, mode, None, Some(page)).await;
                assert!(matches!(observed, Observation::Unknown), "{status}");
            }
        }
    }
    let other = reply(404, json!({"requestKey":"other"}));
    let (observed, _) = exchange(&f, &l, true, Mode::Lookup, None, Some(other)).await;
    assert!(matches!(observed, Observation::Unknown));
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn an_empty_404_never_says_that_a_key_is_unknown() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    let empty = "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let (observed, _) = exchange(&f, &l, true, Mode::Lookup, None, Some(empty.into())).await;
    assert!(matches!(observed, Observation::Unknown));
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn retirement_is_correlated_and_prevents_late_arrival() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    let key = &f.request.operation_key;
    let digest = f.request.protected["prepared"]["requestDigest"]
        .as_str()
        .unwrap();
    let mut partner = Partner::default();
    assert!(matches!(
        partner.attempt(&f, &l, Mode::Lookup).await,
        Observation::NoReceipt
    ));
    for field in ["requestKey", "requestDigest", "code"] {
        let mut v = json!({"requestKey":key,"requestDigest":digest,"code":"key_retired"});
        v[field] = json!("changed");
        let (observed, _) = exchange(&f, &l, true, Mode::Close, None, Some(reply(410, v))).await;
        assert!(matches!(observed, Observation::Invalid));
    }
    let retired = partner.attempt(&f, &l, Mode::Close).await;
    assert!(
        matches!(retired,Observation::Closed{evidence} if evidence["key"]==*key&&evidence["prevented"]==true)
    );
    assert_eq!(partner.book(key, digest), 410);
    assert_eq!(partner.mutations, 0);
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn only_a_first_definitive_conflict_returns_unavailable() {
    let l = listener(LOCAL).await;
    let mut f = protected_booking(&l, false).await;
    let key = f.request.operation_key.clone();
    for (status, v) in [
        (409, json!({"requestKey":"other","code":"slot_taken"})),
        (201, json!({"requestKey":key})),
        (201, json!({"requestKey":"other","id":"confirmed"})),
        (
            201,
            json!({"requestKey":key,"requestDigest":"other","id":"confirmed"}),
        ),
    ] {
        let (result, _) =
            exchange(&f, &l, true, Mode::Dispatch, None, Some(reply(status, v))).await;
        assert!(matches!(result, Observation::Invalid));
    }
    for v in [
        json!({"requestKey":key,"code":"duplicate"}),
        json!({"requestKey":key,"code":"slot_taken","id":"confirmed"}),
    ] {
        let (result, _) = exchange(&f, &l, true, Mode::Dispatch, None, Some(reply(409, v))).await;
        assert!(matches!(result, Observation::Unknown));
    }
    let conflict = reply(409, json!({"requestKey":key,"code":"slot_taken"}));
    let (result, _) = exchange(&f, &l, true, Mode::Dispatch, None, Some(conflict)).await;
    assert!(
        matches!(result,Observation::Confirmed{output,..} if output==json!({"status":"unavailable"}))
    );
    f.request
        .protected
        .as_object_mut()
        .unwrap()
        .remove("dispatchAttempt");
    assert!(matches!(f.dispatch().await, Observation::Denied));
    f.request.protected["prepared"]["requestDigest"] = json!("changed");
    assert!(matches!(
        f.owner.observe(&f.request, Mode::Lookup, None).await,
        Observation::Denied
    ));
    assert!(timeout(Duration::from_millis(25), l.accept())
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn acceptance_requires_authorized_durable_bounded_proof_and_original_receipt() {
    use chrono::{Duration as Interval, Utc};
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, true).await;
    let key = &f.request.operation_key;
    let digest = &f.request.protected["prepared"]["requestDigest"];
    let now = Utc::now();
    let value = json!({"requestKey":key,"requestDigest":digest,"acceptanceId":"receipt-1",
        "durable":true,"createdAt":now,"availableUntil":now+Interval::seconds(12)});
    for (field, bad) in [
        ("durable", json!(false)),
        ("acceptanceId", json!("")),
        ("requestDigest", json!("different")),
        ("availableUntil", json!(now - Interval::seconds(5))),
        ("availableUntil", json!(now + Interval::seconds(16))),
    ] {
        let mut v = value.clone();
        v[field] = bad;
        let (result, _) = exchange(&f, &l, true, Mode::Dispatch, None, Some(reply(202, v))).await;
        assert!(matches!(result, Observation::Invalid));
    }
    let (result, _) = exchange(
        &f,
        &l,
        true,
        Mode::Dispatch,
        None,
        Some(reply(202, value.clone())),
    )
    .await;
    let Observation::Accepted(saved) = result else {
        panic!("durable acceptance absent")
    };
    let (result, _) = exchange(
        &f,
        &l,
        true,
        Mode::Lookup,
        Some(&saved),
        Some(reply(202, value)),
    )
    .await;
    assert!(matches!(result, Observation::Pending));
    for id in ["other", "receipt-1"] {
        let (result, _) = exchange(
            &f,
            &l,
            true,
            Mode::Lookup,
            Some(&saved),
            Some(reply(
                200,
                json!({"requestKey":key,"id":"confirmed","acceptanceId":id}),
            )),
        )
        .await;
        if id == "other" {
            assert!(matches!(result, Observation::Invalid))
        } else {
            confirmed(result)
        }
    }
    let mut shifted = saved.clone();
    shifted.available_until += Interval::seconds(1);
    assert!(matches!(
        f.owner
            .observe(&f.request, Mode::Lookup, Some(&shifted))
            .await,
        Observation::Invalid
    ));
    let mut stale = saved.clone();
    stale.binding["requestDigest"] = json!("changed");
    assert!(matches!(
        f.owner
            .observe(&f.request, Mode::Lookup, Some(&stale))
            .await,
        Observation::Invalid
    ));
    assert!(matches!(
        f.owner
            .observe(&f.request, Mode::Dispatch, Some(&saved))
            .await,
        Observation::Invalid
    ));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

fn manual() -> (Value, Value) {
    let spec = json!({"connection":"mail","method":{"from":"verb"},"effect":"write","path":"/send/{item}",
        "inputs":{"item":{"type":"string","maximumLength":48},"verb":{"type":"string","maximumLength":16}},
        "query":[{"name":"tag","value":{"from":"item"}},{"name":"tag","value":{"value":"b"}}],
        "headers":{"Accept":[{"value":"text/plain"},{"value":"application/json"}]},
        "body":{"multipart":[{"name":"item","mediaType":"text/plain","source":{"from":"item"}},
            {"name":"again","mediaType":"text/plain","source":{"value":"second"}}]},
        "mediaType":"multipart/form-data","responses":{"200":{"status":"seen","fields":{"result":{"type":"string","body":"text","maximumLength":32}}}},
        "recovery":{"method":"reconcile","protection":"none","settlement":"manual","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":15,"evidenceSeconds":60}});
    let mut config = policy();
    config["destination"] = json!("fixed");
    config["effect"] = json!("write");
    config["path"] = spec["path"].clone();
    config["methods"] = json!(["SUBMIT", "PATCH"]);
    (spec, config)
}

#[tokio::test]
#[ignore = "requires a disposable private listener"]
async fn custom_method_ordered_segments_and_parts_manual_uncertainty_never_replays() {
    let l = listener(LOCAL).await;
    let (spec, mut config) = manual();
    allow(&mut config, &[&l]);
    let origin = Some(format!("http://{}", l.local_addr().unwrap()));
    let mut f = fixture(
        spec.clone(),
        config.clone(),
        origin.clone(),
        false,
        json!({"item":"a/b %","verb":"SUBMIT"}),
    )
    .unwrap();
    f.prepare().await;
    let (observed, packet) = exchange(&f, &l, false, Mode::Dispatch, None, None).await;
    assert!(matches!(observed, Observation::Unknown));
    packet.request("SUBMIT", "/send/a%2Fb%20%25?tag=a%2Fb+%25&tag=b");
    let headers = packet.head.to_ascii_lowercase();
    assert!(
        headers.find("accept: text/plain").unwrap()
            < headers.find("accept: application/json").unwrap()
    );
    assert!(packet.header("authorization").is_none());
    let boundary = packet
        .header("content-type")
        .unwrap()
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    assert!(packet.body==format!("--{boundary}\r\nContent-Disposition: form-data; name=\"item\"\r\nContent-Type: text/plain\r\n\r\na/b %\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"again\"\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--{boundary}--\r\n").as_bytes());
    f.request.protected["dispatchAttempt"] = json!(2);
    assert!(matches!(f.dispatch().await, Observation::Denied));
    for mode in [Mode::Lookup, Mode::Close] {
        assert!(matches!(
            f.owner.observe(&f.request, mode, None).await,
            Observation::Unknown
        ));
    }
    let bad = fixture(
        spec.clone(),
        config.clone(),
        origin.clone(),
        false,
        json!({"item":"a","verb":"DELETE"}),
    )
    .unwrap();
    assert!(!bad.owner.permits(&bad.request).await);
    let mut limited = spec;
    limited["limits"] = json!({"maximumRequestBytes":80});
    let mut f = fixture(
        limited,
        config,
        origin,
        false,
        json!({"item":"a","verb":"PATCH"}),
    )
    .unwrap();
    // Refused before the step is reserved.
    f.request.protected["dispatchAttempt"] = json!(1);
    assert!(matches!(
        f.owner.prepare(&f.request).await,
        Err(registry_flow::Error::Invalid)
    ));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

/// The credential is known only at the send, so its size is checked there.
#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_credential_that_exceeds_the_approved_request_size_is_not_sent() {
    let l = listener(LOCAL).await;
    let mut policy = booking_grant();
    policy["caBundleRef"] = json!("secret:file/ca.pem");
    policy["verifiedFields"] = json!(["visit"]);
    allow(&mut policy, &[&l]);
    let origin = format!("https://{}", l.local_addr().unwrap());
    let approved = |limit: usize| {
        let mut spec = booking();
        spec["limits"] = json!({"maximumRequestBytes":limit});
        let values = json!({"applicationRef":"case"});
        fixture(spec, policy.clone(), Some(origin.clone()), true, values).unwrap()
    };
    let mut limit = 64;
    let mut f = approved(limit);
    while f.owner.prepare(&f.request).await.is_err() {
        limit += 1;
        assert!(limit < 1024, "no size passes the check before the send");
        f = approved(limit);
    }
    f.prepare().await;
    assert!(matches!(f.dispatch().await, Observation::Invalid));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires a disposable private listener"]
async fn only_a_connection_that_was_never_made_proves_that_nothing_left() {
    let l = listener(LOCAL).await;
    let address = l.local_addr().unwrap();
    let origin = format!("http://{address}");
    let (spec, mut config) = manual();
    allow(&mut config, &[&l]);
    config["maximumRequestsPerMinute"] = json!(5);
    let mut write = fixture(
        spec,
        config.clone(),
        Some(origin.clone()),
        false,
        json!({"item":"a","verb":"PATCH"}),
    )
    .unwrap();
    write.prepare().await;
    let mut reading = policy();
    allow(&mut reading, &[&l]);
    let link = json!({"link":origin});
    let mut routed = fixture(dynamic(), reading.clone(), None, false, link.clone()).unwrap();
    routed.prepare().await;
    let mut spec = dynamic();
    spec.as_object_mut().unwrap().remove("afterBudget");
    let mut read = fixture(spec, reading, None, false, link).unwrap();
    read.prepare().await;

    drop(l);
    for f in [&write, &read] {
        assert!(matches!(f.dispatch().await, Observation::NotDispatched));
    }
    let mut unnamed = fixture(
        manual().0,
        config,
        Some("http://partner.invalid:8080".into()),
        false,
        json!({"item":"a","verb":"PATCH"}),
    )
    .unwrap();
    unnamed.prepare().await;
    assert!(matches!(
        unnamed.dispatch().await,
        Observation::NotDispatched
    ));
    // Its author chose a route for an exhausted budget. Each attempt counts.
    assert!(matches!(routed.dispatch().await, Observation::Unknown));

    // An answer from a gateway does not say whether the request went on.
    let l = TcpListener::bind(address).await.unwrap();
    for f in [&write, &read] {
        for code in [429, 502, 503, 504] {
            let answer = Some(reply(code, json!({})));
            let (observed, _) = exchange(f, &l, false, Mode::Dispatch, None, answer).await;
            assert!(matches!(observed, Observation::Unknown), "{code}");
        }
    }
    // The installation permits five requests a minute. The next stays here.
    assert!(matches!(write.dispatch().await, Observation::NotDispatched));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

#[tokio::test]
#[ignore = "requires a disposable private listener"]
async fn text_form_and_read_failures_are_distinct() {
    let l = listener(LOCAL).await;
    let (spec, mut config) = manual();
    allow(&mut config, &[&l]);
    let origin = format!("http://{}", l.local_addr().unwrap());
    for (body, mime, expected) in [
        (json!({"text":{"from":"item"}}), "text/plain", "a/b %"),
        (
            json!({"form":[{"name":"item","value":{"from":"item"}},{"name":"item","value":{"value":true}}]}),
            "application/x-www-form-urlencoded",
            "item=a%2Fb+%25&item=true",
        ),
    ] {
        let mut spec = spec.clone();
        spec["body"] = body;
        spec["mediaType"] = json!(mime);
        let mut f = fixture(
            spec,
            config.clone(),
            Some(origin.clone()),
            false,
            json!({"item":"a/b %","verb":"PATCH"}),
        )
        .unwrap();
        f.prepare().await;
        let (response, packet) = exchange(
            &f,
            &l,
            false,
            Mode::Dispatch,
            None,
            Some(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndone"
                    .into(),
            ),
        )
        .await;
        assert!(
            matches!(response,Observation::Confirmed{output,..} if output==json!({"status":"seen","result":"done"}))
        );
        assert!(packet.header("content-type") == Some(mime) && packet.body == expected.as_bytes());
    }
    let mut config = policy();
    allow(&mut config, &[&l]);
    let mut spec = dynamic();
    spec["limits"] = json!({"maximumResponseBytes":32});
    let mut f = fixture(spec, config, None, false, json!({"link":origin})).unwrap();
    f.prepare().await;
    // A read over the approved limit cannot be retried with a larger
    // installation limit. This applies to both fixed and chunked bodies.
    for response in [
        reply(200, json!({"name":"value","extra":"data too long"})),
        reply(200, json!({"name":"a".repeat(33)})),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n21\r\n123456789012345678901234567890123\r\n0\r\n\r\n".into(),
    ] {
        let (observed, _) = exchange(&f, &l, false, Mode::Dispatch, None, Some(response)).await;
        assert!(matches!(observed, Observation::Invalid));
    }
    for response in [
        reply(200, json!({"name":true})),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"name\":\"x\",\"name\":\"y\"}".into(),
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".into(),
        "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".into(),
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".into(),
    ] {
        let (observed, _) = exchange(&f, &l, false, Mode::Dispatch, None, Some(response)).await;
        assert!(matches!(observed, Observation::Unknown));
    }
    for code in [401, 403, 407, 451, 429, 503] {
        let (observed, _) = exchange(
            &f,
            &l,
            false,
            Mode::Dispatch,
            None,
            Some(reply(code, json!({}))),
        )
        .await;
        if matches!(code, 407 | 429 | 503) {
            assert!(matches!(observed, Observation::Unknown))
        } else {
            assert!(matches!(observed, Observation::Denied))
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable private listeners"]
async fn redirects_are_opt_in_bounded_and_charged_at_each_hop() {
    let l = listener(LOCAL).await;
    let other = listener("FLOW_TEST_SECOND_IP").await;
    let mut config = policy();
    allow(&mut config, &[&l, &other]);
    config["maximumRedirects"] = json!(2);
    let mut spec = dynamic();
    spec["limits"] = json!({"maximumRedirects":1,"maximumRequestsPerMinute":3});
    let mut f = fixture(
        spec,
        config,
        None,
        false,
        json!({"link":format!("http://{}/one",l.local_addr().unwrap())}),
    )
    .unwrap();
    f.prepare().await;
    let follow = async {
        for (path, answer) in [
            (
                "/one",
                "HTTP/1.1 302 Found\r\nLocation: /two\r\nContent-Length: 0\r\n\r\n".to_string(),
            ),
            ("/two", reply(200, json!({"name":"second"}))),
        ] {
            let (s, _) = l.accept().await.unwrap();
            serve(s, Some(&answer)).await.request("GET", path);
        }
    };
    let (observed, peer) = tokio::join!(f.dispatch(), timeout(WAIT, follow));
    peer.unwrap();
    assert!(matches!(observed,Observation::Confirmed{output,..} if output["name"]=="second"));
    let redirect = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/other\r\nContent-Length: 0\r\n\r\n",
        other.local_addr().unwrap()
    );
    let (observed, _) = exchange(&f, &l, false, Mode::Dispatch, None, Some(redirect)).await;
    assert!(matches!(observed, Observation::Unknown));
    assert!(matches!(f.dispatch().await, Observation::Unknown));
    for listener in [&l, &other] {
        assert!(timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err());
    }
}

async fn private_file(local: Option<&TcpListener>) -> Fixture {
    use registry_platform_canonical_json::canonicalize_json;
    let mut spec = booking();
    spec["inputs"]["file"] = json!({"type":"reference","basis":"confirmed","resource":{"kind":"file","name":"content","source":"store.archive"}});
    spec["mediaType"] = json!("application/pdf");
    spec["headers"] = json!({"Idempotency-Key":{"from":"operationKey"}});
    spec["body"] = json!({"file":{"from":"file"}});
    let mut grant = booking_grant();
    let origin = if let Some(l) = local {
        grant["caBundleRef"] = json!("secret:file/ca.pem");
        allow(&mut grant, &[l]);
        format!("https://{}", l.local_addr().unwrap())
    } else {
        "https://10.20.30.5".to_owned()
    };
    let version = Uuid::new_v4().to_string();
    let document = Uuid::new_v4().to_string();
    let setup = |grant| {
        fixture(
            spec.clone(),
            grant,
            Some(origin.clone()),
            false,
            json!({"applicationRef":"case","file":version}),
        )
    };
    assert!(setup(grant.clone()).is_err());
    grant["files"] = json!({"file":{"role":"attachment","operation":"archive.store","mediaType":"application/pdf"}});
    let mut f = setup(grant).unwrap();
    assert!(!f.owner.permits(&f.request).await);
    let r = &mut f.request;
    let occurrence = Occurrence {
        run: r.run.to_string(),
        scope: vec![],
        step: "store".into(),
    };
    let key = occurrence
        .effect(
            "test",
            "renewal",
            "archive.store",
            "store.archive",
            "business",
        )
        .unwrap();
    let caller = json!({"issuer":"fixture","subject":"worker"});
    let scope = sha256_uri(
        &canonicalize_json(&json!([
            "delivery-scope-v2",
            r.run,
            "renewal",
            r.binding_revision,
            caller
        ]))
        .unwrap(),
    );
    r.protected["caller"] = caller;
    r.protected["roles"] = json!({"attachment":"store.version"});
    r.protected["occurrenceRoles"] = json!({"attachment":[occurrence.key().unwrap()]});
    r.protected["steps"] = json!({"store":{"operation":"archive.store","operationKey":key,"procedure":"renewal","occurrence":occurrence,
        "output":{"status":"ready","document":document,"version":version},
        "evidence":{"trace":{"key":key,"step":"store","scope":scope,"operation":"archive.store","request":sha256_uri(b"request")},
            "receipt":{"application":"case","ready":{"subject":scope,"store":sha256_uri(b"store"),"document":document,"version":version,
                "digest":sha256_uri(b"test"),"length":4,"media_type":"application/pdf"}}}}});
    f
}

#[tokio::test]
async fn round_source_checks_the_key_of_the_selected_file_release() {
    use registry_flow_core::Frame;
    let mut f = private_file(None).await;
    let r = &mut f.request;
    let current = Occurrence {
        run: r.run.to_string(),
        step: r.step.clone(),
        scope: vec![Frame::Pass {
            site: "again".into(),
            pass: 2,
        }],
    };
    r.protected["occurrence"] = json!(current);
    r.operation_key = current
        .effect("test", "renewal", &r.operation, &r.destination, "business")
        .unwrap();
    assert!(f.owner.prepare(r).await.unwrap().is_some());
    for wrong in [
        Frame::Pass {
            site: "again".into(),
            pass: 1,
        },
        Frame::Branch {
            site: "fork".into(),
            edge: "other".into(),
        },
    ] {
        let mut swapped = r.clone();
        let source = Occurrence {
            step: "store".into(),
            scope: vec![wrong],
            run: r.run.to_string(),
        };
        let key = source
            .effect(
                "test",
                "renewal",
                "archive.store",
                "store.archive",
                "business",
            )
            .unwrap();
        let prior = &mut swapped.protected["steps"]["store"];
        prior["occurrence"] = json!(source);
        prior["operationKey"] = json!(key);
        prior["evidence"]["trace"]["key"] = json!(key);
        assert!(matches!(
            f.owner.prepare(&swapped).await,
            Err(Error::Denied)
        ));
    }
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn private_version_requires_grant_source_scope_and_original_proof() {
    let l = listener(LOCAL).await;
    let mut f = private_file(Some(&l)).await;
    f.prepare().await;
    let saved = f.request.protected.clone();
    for (path, bad) in [
        ("/steps/store/operationKey", json!("different")),
        (
            "/steps/store/evidence/receipt/ready/subject",
            json!("different"),
        ),
        (
            "/steps/store/evidence/receipt/ready/digest",
            json!(sha256_uri(b"other")),
        ),
        (
            "/steps/store/evidence/receipt/ready/version",
            json!(Uuid::new_v4()),
        ),
        (
            "/steps/store/evidence/trace/request",
            json!(sha256_uri(b"other")),
        ),
        (
            "/steps/store/evidence/trace/scope",
            json!(sha256_uri(b"other")),
        ),
        (
            "/steps/store/evidence/receipt/ready/media_type",
            json!("text/plain"),
        ),
        ("/roles/attachment", json!("other.version")),
    ] {
        f.request.protected = saved.clone();
        *f.request.protected.pointer_mut(path).unwrap() = bad;
        assert!(!f.owner.permits(&f.request).await, "{path}");
    }
    // Only a dispatch reads the file, so only a dispatch needs room for it.
    f.request.protected = saved;
    f.request
        .protected
        .as_object_mut()
        .unwrap()
        .remove("prepared");
    let length = "/steps/store/evidence/receipt/ready/length";
    *f.request.protected.pointer_mut(length).unwrap() = json!(1_000_000);
    f.prepare().await;
    assert!(f.owner.permits(&f.request).await);
    assert!(matches!(f.dispatch().await, Observation::NotDispatched));
    let missing = Some(reply(404, json!({"requestKey":f.request.operation_key})));
    let (asked, _) = exchange(&f, &l, true, Mode::Lookup, None, missing).await;
    assert!(matches!(asked, Observation::NoReceipt));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

/// No request can leave before the TLS start is complete. A partner that hangs
/// up then may answer the next time. One that answers with something else than
/// TLS is refused.
#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_partner_that_hangs_up_during_the_tls_start_is_asked_again() {
    let l = listener(LOCAL).await;
    let f = protected_booking(&l, false).await;
    for (heard, said) in [
        (0, ""),
        (1, ""),
        (4096, ""),
        (4096, "HTTP/1.1 400 No\r\n\r\n"),
    ] {
        let peer = async {
            let (mut stream, _) = l.accept().await.unwrap();
            let mut hello = vec![0; heard];
            if heard > 0 {
                assert!(stream.read(&mut hello).await.unwrap() > 0);
            }
            stream.write_all(said.as_bytes()).await.unwrap();
        };
        let (observed, met) = tokio::join!(f.dispatch(), timeout(WAIT, peer));
        met.unwrap();
        if said.is_empty() {
            assert!(matches!(observed, Observation::NotDispatched), "{heard}");
        } else {
            assert!(matches!(observed, Observation::Denied));
        }
    }
    let mut partner = Partner::default();
    confirmed(partner.attempt(&f, &l, Mode::Dispatch).await);
    assert_eq!(partner.mutations, 1);
}

/// The only thread that can look up an address is busy until the limit.
#[test]
fn an_address_check_that_runs_out_of_time_was_not_sent() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, held) = std::sync::mpsc::channel::<()>();
    runtime.spawn_blocking(move || held.recv());
    runtime.block_on(async {
        let (spec, config) = manual();
        let origin = Some("http://partner.invalid:8080".into());
        let values = json!({"item":"a","verb":"PATCH"});
        let mut f = fixture(spec, config, origin, false, values).unwrap();
        f.prepare().await;
        assert!(matches!(f.dispatch().await, Observation::NotDispatched));
    });
    release.send(()).unwrap();
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn untrusted_certificate_never_releases_credentials() {
    let l = listener(LOCAL).await;
    let mut grant = named_booking_grant();
    allow(&mut grant, &[&l]);
    let mut f = fixture(
        booking(),
        grant,
        Some(format!("https://{}", l.local_addr().unwrap())),
        true,
        json!({"applicationRef":"case"}),
    )
    .unwrap();
    f.prepare().await;
    let peer = async {
        let (stream, _) = l.accept().await.unwrap();
        assert!(tls().accept(stream).await.is_err());
    };
    let (result, handshake) = tokio::join!(f.dispatch(), timeout(WAIT, peer));
    handshake.unwrap();
    assert!(matches!(result, Observation::Denied));
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn generic_booking_has_no_authority_and_202_never_waits() {
    let l = listener(LOCAL).await;
    let mut grant = booking_grant();
    grant["caBundleRef"] = json!("secret:file/ca.pem");
    allow(&mut grant, &[&l]);
    let mut spec = booking();
    spec["responses"]["202"] = json!({"status":"queued"});
    let setup = |grant| {
        fixture(
            spec.clone(),
            grant,
            Some(format!("https://{}", l.local_addr().unwrap())),
            false,
            json!({"applicationRef":"case"}),
        )
    };
    let mut denied = grant.clone();
    denied["verifiedFields"] = json!(["visit"]);
    assert!(setup(denied).is_err());
    let mut denied = grant.clone();
    denied["protocol"]["acceptanceSeconds"] = json!(15);
    assert!(setup(denied).is_err());
    let mut f = setup(grant.clone()).unwrap();
    f.prepare().await;
    let mut partner = Partner::default();
    confirmed(partner.attempt(&f, &l, Mode::Dispatch).await);
    assert_eq!(partner.mutations, 1);
    let mut f = setup(grant).unwrap();
    f.prepare().await;
    let (observed, _) = exchange(
        &f,
        &l,
        true,
        Mode::Dispatch,
        None,
        Some(reply(
            202,
            json!({"requestKey":f.request.operation_key,"durable":true,"acceptanceId":"claim"}),
        )),
    )
    .await;
    assert!(
        matches!(observed,Observation::Confirmed{output,..} if output==json!({"status":"queued"}))
    );
}
