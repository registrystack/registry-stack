// SPDX-License-Identifier: Apache-2.0

//! Serve tests for the seal route: the real `registry-document-generation` binary sealing
//! the `sealed-notice` test bundle with a seal from a throwaway test PKI,
//! timestamped by a loopback RFC 3161 authority, under a test OIDC issuer.
//! Every key is generated at test time; nothing leaves the loopback
//! interface.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use registry_platform_crypto::document_signature::test_support::{
    refuse_timestamp_request, respond_to_timestamp_request, respond_to_timestamp_request_with,
    verify_detached_signature, EssAttribute, TestPki, TestSeal, TestTransit,
    TEST_SEAL_ORGANIZATION,
};
use registry_platform_crypto::{
    generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk, SigningAlgorithm,
};
use registry_platform_testing::RefusingPort;
use sha2::{Digest, Sha256};

mod common;
use common::{answers_render_health, reserved_port, server_output};
#[path = "common/signed_pdf.rs"]
mod signed_pdf;
use signed_pdf::{find, read_signed_file};

/// No render of these tests may meet its deadline: on a loaded machine a worker
/// has taken longer than 20 seconds to start and render.
const LIMITS: &str = "limits:\n  renderTimeoutSeconds: 300\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 8388608\n  maximumConcurrentRenders: 2\n";
const NOTICE_BODY: &str =
    r#"{"issuedAt":"2026-09-16T10:32:00Z","data":{"reference":"N-1","body":"Hello."}}"#;
const SEAL_CLIENT: &str = "records-service";
const OTHER_CLIENT: &str = "portal";
/// The envelope the template receives for `NOTICE_BODY`, as RFC 8785 bytes,
/// before the seal route adds its `signing` member.
const PLAIN_ENVELOPE: &str = r#"{"assets":{},"data":{"body":"Hello.","reference":"N-1"},"document":{"id":"notice","version":2},"issuedAt":"2026-09-16T10:32:00Z","labels":{}}"#;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn base64_decode(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .expect("base64")
}

fn write_secret(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn physical_tempdir() -> PathBuf {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().canonicalize().expect("physical tempdir path");
    let _ = dir.keep();
    path
}

fn now_seconds() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole second")
}

// ----- Loopback timestamp authority -----

#[derive(Clone, Copy)]
enum TsaMode {
    Grant,
    GrantDevelopment,
    Reject,
    ServerError,
    Oversize,
    Garbage,
    /// Read the query and answer nothing. The connection stays open until
    /// [`Tsa::release`], and closes at once after it.
    Silent,
    /// Grant a token whose signer carries no ESS signing-certificate
    /// attribute.
    Unbound,
}

struct Tsa {
    port: u16,
    /// Whether the authority answers over HTTPS.
    tls: bool,
    requests: Arc<AtomicUsize>,
    content_types: Arc<Mutex<Vec<String>>>,
    /// For each request: its request line, `Accept` and `User-Agent`.
    wire: Arc<Mutex<Vec<String>>>,
    /// The root certificate the authority's timestamp chain leads to.
    root_pem: String,
    held: Arc<Gate>,
}

/// What a [`TsaMode::Silent`] authority waits on.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    fn wait(&self) {
        let open = self.open.lock().unwrap();
        drop(self.opened.wait_while(open, |open| !*open).unwrap());
    }
}

impl Tsa {
    /// Let a [`TsaMode::Silent`] authority drop the connections it holds, and
    /// every later one, without an answer.
    fn release(&self) {
        self.held.open();
    }

    fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}/tsr", self.port)
    }
}

fn read_http_request(stream: &mut impl Read) -> (String, Vec<u8>) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let split = loop {
        let n = stream.read(&mut buf).expect("read request");
        assert!(n > 0, "the request ended before its headers");
        raw.extend_from_slice(&buf[..n]);
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .expect("content-length");
    let mut body = raw[split + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut buf).expect("read body");
        assert!(n > 0, "the request ended before its body");
        body.extend_from_slice(&buf[..n]);
    }
    (head, body)
}

fn start_tsa(mode: TsaMode) -> Tsa {
    start_tsa_over(mode, None)
}

/// [`start_tsa`] over HTTPS, under a certificate for `127.0.0.1` that a
/// private certificate authority issued. Returns the authority's PEM
/// certificate too, which no platform root store holds.
fn start_tsa_under_private_ca(mode: TsaMode) -> (Tsa, String) {
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut authority =
        rcgen::CertificateParams::new(Vec::<String>::new()).expect("private CA parameters");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key = rcgen::KeyPair::generate().expect("private CA key");
    let authority_certificate = authority
        .self_signed(&authority_key)
        .expect("private CA certificate");
    let server_key = rcgen::KeyPair::generate().expect("server key");
    let server = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("server parameters")
        .signed_by(
            &server_key,
            &rcgen::Issuer::from_params(&authority, &authority_key),
        )
        .expect("the private CA signs the server certificate");
    let config =
        rustls::ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![server.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )
            .expect("TLS server configuration");
    (
        start_tsa_over(mode, Some(Arc::new(config))),
        pem_certificate(authority_certificate.der()),
    )
}

/// One DER certificate as a PEM block.
fn pem_certificate(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn start_tsa_over(mode: TsaMode, tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>) -> Tsa {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tsa");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let content_types = Arc::new(Mutex::new(Vec::new()));
    let wire = Arc::new(Mutex::new(Vec::new()));
    let (counter, seen) = (Arc::clone(&requests), Arc::clone(&content_types));
    let seen_wire = Arc::clone(&wire);
    let held = Arc::new(Gate::default());
    let gate = Arc::clone(&held);
    let pki = TestPki::generate().expect("tsa pki");
    let root_pem = pki.root_certificate_pem();
    let over_tls = tls.is_some();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            counter.fetch_add(1, Ordering::SeqCst);
            match &tls {
                None => answer_timestamp_request(stream, mode, &pki, &seen, &seen_wire, &gate),
                Some(config) => {
                    let Ok(connection) =
                        tokio_rustls::rustls::ServerConnection::new(Arc::clone(config))
                    else {
                        continue;
                    };
                    let mut stream = tokio_rustls::rustls::StreamOwned::new(connection, stream);
                    // A client that does not trust the certificate ends the
                    // handshake before it sends a query.
                    if stream.conn.complete_io(&mut stream.sock).is_err() {
                        continue;
                    }
                    answer_timestamp_request(stream, mode, &pki, &seen, &seen_wire, &gate);
                }
            }
        }
    });
    Tsa {
        port,
        tls: over_tls,
        requests,
        content_types,
        wire,
        root_pem,
        held,
    }
}

fn answer_timestamp_request(
    mut stream: impl Read + Write,
    mode: TsaMode,
    pki: &TestPki,
    seen: &Mutex<Vec<String>>,
    wire: &Mutex<Vec<String>>,
    held: &Gate,
) {
    let (head, query) = read_http_request(&mut stream);
    let header = |wanted: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.trim().to_owned())
            .unwrap_or_default()
    };
    seen.lock().unwrap().push(header("content-type"));
    wire.lock().unwrap().push(format!(
        "{} accept={} user-agent={}",
        head.lines().next().unwrap_or_default(),
        header("accept"),
        header("user-agent")
    ));
    if matches!(mode, TsaMode::Silent) {
        held.wait();
        return;
    }
    let reply = "application/timestamp-reply";
    let (status, content_type, body) = match mode {
        TsaMode::Grant | TsaMode::GrantDevelopment => (
            "200 OK",
            reply,
            respond_to_timestamp_request(&query, pki, now_seconds()).expect("grant"),
        ),
        TsaMode::Reject => (
            "200 OK",
            reply,
            refuse_timestamp_request(&query, pki).expect("reject"),
        ),
        TsaMode::ServerError => (
            "500 Internal Server Error",
            "text/plain",
            b"unavailable".to_vec(),
        ),
        TsaMode::Oversize => ("200 OK", reply, vec![0x30; 70 * 1024]),
        TsaMode::Garbage => ("200 OK", reply, b"not a timestamp reply".to_vec()),
        TsaMode::Unbound => (
            "200 OK",
            reply,
            respond_to_timestamp_request_with(&query, pki, now_seconds(), EssAttribute::Absent)
                .expect("grant"),
        ),
        TsaMode::Silent => unreachable!("a silent authority never answers"),
    };
    let posture_header = if matches!(mode, TsaMode::GrantDevelopment) {
        "Registry-Posture: development\r\n"
    } else {
        ""
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{posture_header}\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

// ----- Deployment -----

/// How the fixture declares its one seal.
struct SealSpec {
    /// `timestampAuthority` url, or `None` for the named B-B choice.
    tsa_url: Option<String>,
    /// The seal certificate and key; `key_of` replaces the private key with
    /// another seal's.
    seal: TestSeal,
    key_of: Option<TestSeal>,
}

/// How the fixture's seal signs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signer {
    /// A `local-jwk` key file, under `assuranceProfile: local`.
    KeyFile,
    /// A key behind a [`TestTransit`] proxy, under `assuranceProfile: production`.
    Transit,
}

/// The Transit key a [`Signer::Transit`] seal names.
const TRANSIT_MOUNT: &str = "transit";
const TRANSIT_KEY: &str = "render-seal";
const TRANSIT_KEY_VERSION: u32 = 3;

/// How long a seal waits for its Transit proxy or timestamp authority. No
/// test but the ones that shorten it with [`shorten_attempt`] waits it out,
/// so a loaded machine cannot turn an answer into a timeout.
const ATTEMPT_MILLISECONDS: u64 = 30_000;

struct Fixture {
    home: PathBuf,
    runtime_path: PathBuf,
    oidc_key: PrivateJwk,
    /// The Transit proxy a [`Signer::Transit`] seal signs through, while it
    /// runs.
    transit: Option<TestTransit>,
    /// The key that proxy serves.
    transit_key: Option<PrivateJwk>,
}

fn seal_pki() -> TestPki {
    TestPki::generate().expect("seal pki")
}

/// The seal key as the secret file holds it. `PrivateJwk` serializes only
/// its public half, so the private members are written out here.
fn private_jwk_json(jwk: &PrivateJwk) -> String {
    let mut members = serde_json::Map::new();
    members.insert("kty".to_owned(), jwk.kty.clone().into());
    for (name, value) in [
        ("kid", &jwk.kid),
        ("alg", &jwk.alg),
        ("crv", &jwk.crv),
        ("x", &jwk.x),
        ("y", &jwk.y),
        ("d", &jwk.d),
    ] {
        if let Some(value) = value {
            members.insert(name.to_owned(), value.clone().into());
        }
    }
    serde_json::Value::Object(members).to_string()
}

fn package(home: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sealed-notice");
    let output = home.join("package");
    let packaged = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["package", "--bundle"])
        .arg(&source)
        .arg("--output")
        .arg(&output)
        .output()
        .expect("run registry-document-generation package");
    assert!(
        packaged.status.success(),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );
    output
}

fn deployment(seal: Option<SealSpec>) -> Fixture {
    deployment_signed_by(seal, Signer::KeyFile)
}

/// [`deployment`], its seal signing as `signer` says.
fn deployment_signed_by(seal: Option<SealSpec>, signer: Signer) -> Fixture {
    let home = physical_tempdir();
    let mut transit = None;
    let mut transit_key = None;
    let package = package(&home);
    std::fs::create_dir(home.join("audit")).unwrap();
    let oidc_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    write_secret(
        &home.join("jwks.json"),
        &serde_json::json!({"keys":[oidc_key.public()]}).to_string(),
    );
    let signing = match seal {
        None => String::new(),
        Some(spec) => {
            std::fs::write(home.join("chain.pem"), spec.seal.chain_pem()).unwrap();
            let key = spec.key_of.as_ref().unwrap_or(&spec.seal);
            let (signer, profile) = match signer {
                Signer::KeyFile => {
                    write_secret(&home.join("seal.jwk"), &private_jwk_json(key.private_jwk()));
                    (
                        "        type: local-jwk\n        privateKeyRef: secret:file/seal.jwk\n"
                            .to_owned(),
                        "local",
                    )
                }
                Signer::Transit => {
                    let socket = home.join("transit.sock");
                    transit = Some(start_transit(&socket, key.private_jwk()));
                    transit_key = Some(key.private_jwk().clone());
                    (
                        format!(
                            "        type: transit\n        unixSocketPath: {}\n        mount: {TRANSIT_MOUNT}\n        keyName: {TRANSIT_KEY}\n        keyVersion: {TRANSIT_KEY_VERSION}\n        attemptTimeoutMilliseconds: {ATTEMPT_MILLISECONDS}\n",
                            socket.display()
                        ),
                        "production",
                    )
                }
            };
            let timestamp = match spec.tsa_url {
                Some(url) => format!(
                    "      timestampAuthority:\n        url: {url}\n        attemptTimeoutMilliseconds: {ATTEMPT_MILLISECONDS}\n"
                ),
                None => "      withoutTimestamp: seal-stops-validating-when-certificate-expires\n"
                    .to_owned(),
            };
            format!(
                "assuranceProfile: {profile}\nsigning:\n  seals:\n    ministry:\n      signer:\n{signer}      certificateChainFile: {}\n{timestamp}      allowedClients: [{SEAL_CLIENT}]\n",
                home.join("chain.pem").display()
            )
        }
    };
    let runtime = format!(
        "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\nlistener:\n  bind: 127.0.0.1:{}\n  shutdownGraceMilliseconds: 5000\npackage:\n  root: {}\nsecretProviders:\n  file:\n    root: {}\nauthentication:\n  oidc:\n    issuers:\n      main:\n        issuer: https://issuer.example.test\n        audience: urn:document-generation:test\n        allowedClients: [{OTHER_CLIENT}, {SEAL_CLIENT}]\n        jwksSource:\n          type: static\n          documentRef: secret:file/jwks.json\n{LIMITS}audit:\n  path: {}\n  retentionDays: 90\n{signing}",
        reserved_port(),
        package.display(),
        home.display(),
        home.join("audit/render.jsonl").display()
    );
    let runtime_path = home.join("runtime.yaml");
    std::fs::write(&runtime_path, runtime).unwrap();
    Fixture {
        home,
        runtime_path,
        oidc_key,
        transit,
        transit_key,
    }
}

/// Serve the fixture's Transit key at `socket`, signing with `key`.
fn start_transit(socket: &Path, key: &PrivateJwk) -> TestTransit {
    TestTransit::start(socket, TRANSIT_MOUNT, TRANSIT_KEY, TRANSIT_KEY_VERSION, key)
        .expect("test Transit proxy")
}

fn sealed(tsa: Option<&Tsa>) -> Fixture {
    sealed_by(&seal_pki(), tsa)
}

/// [`sealed`] with a seal certificate `pki` issues.
fn sealed_by(pki: &TestPki, tsa: Option<&Tsa>) -> Fixture {
    deployment(Some(SealSpec {
        tsa_url: tsa.map(Tsa::url),
        seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
        key_of: None,
    }))
}

/// A production seal, its ES256 key held by a [`TestTransit`] proxy and
/// sealing without a timestamp.
fn transit_sealed() -> Fixture {
    deployment_signed_by(
        Some(SealSpec {
            tsa_url: None,
            seal: seal_pki().issue_seal(SigningAlgorithm::Es256).unwrap(),
            key_of: None,
        }),
        Signer::Transit,
    )
}

impl Fixture {
    fn token(&self, scope: &str, client: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        let header = serde_json::json!({"alg":"ES256","kid":self.oidc_key.kid,"typ":"at+jwt"});
        let claims = serde_json::json!({"iss":"https://issuer.example.test","sub":"canary-principal","client_id":client,"aud":"urn:document-generation:test","iat":now,"exp":now+300,"scope":scope});
        let encoded = |value: &serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(value).unwrap())
        };
        let input = format!("{}.{}", encoded(&header), encoded(&claims));
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sign(input.as_bytes(), &self.oidc_key).unwrap());
        format!("{input}.{signature}")
    }

    fn port(&self) -> u16 {
        std::fs::read_to_string(&self.runtime_path)
            .unwrap()
            .lines()
            .find(|l| l.contains("bind:"))
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.trim().parse().ok())
            .expect("port from runtime")
    }

    /// Stop the Transit proxy: a sign call now finds nothing listening.
    fn stop_transit(&mut self) {
        drop(self.transit.take().expect("a running Transit proxy"));
    }

    /// Serve the Transit key again on the same socket, as a restarted
    /// proxy does.
    fn restart_transit(&mut self) {
        let socket = self.home.join("transit.sock");
        std::fs::remove_file(&socket).expect("the stopped proxy's socket file");
        let key = self.transit_key.as_ref().expect("a Transit seal");
        self.transit = Some(start_transit(&socket, key));
    }

    /// The sign calls the Transit proxy has answered.
    fn transit_signatures(&self) -> usize {
        self.transit
            .as_ref()
            .expect("a running Transit proxy")
            .signatures()
    }

    /// Stop the Transit proxy and put a [`StubTransit`] that cannot sign on
    /// its socket.
    fn replace_transit(&mut self, mode: StubMode) -> StubTransit {
        self.transit = None;
        let socket = self.home.join("transit.sock");
        std::fs::remove_file(&socket).expect("the stopped proxy's socket file");
        StubTransit::start(&socket, mode)
    }

    fn audit(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.home.join("audit/render.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).expect("one JSON entry per line"))
            .collect()
    }
}

/// What a [`StubTransit`] does with each connection.
#[derive(Clone, Copy)]
enum StubMode {
    /// Take the connection and never answer, as a proxy stalled on its
    /// Vault does.
    Stall,
    /// Answer each request with a 503, as a proxy whose Vault refuses does.
    Fail,
}

/// A Transit proxy that cannot sign. It records when it takes each
/// connection and counts the sign requests it reads.
struct StubTransit {
    accepted: Arc<Mutex<Vec<Instant>>>,
    sign_requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StubTransit {
    fn start(socket: &Path, mode: StubMode) -> Self {
        let listener =
            std::os::unix::net::UnixListener::bind(socket).expect("bind the stub Transit proxy");
        listener
            .set_nonblocking(true)
            .expect("a nonblocking stub listener");
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let sign_requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let accepted = Arc::clone(&accepted);
            let sign_requests = Arc::clone(&sign_requests);
            let stop = Arc::clone(&stop);
            move || {
                // A stalled connection stays open until the stub stops.
                let mut held = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    let mut stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("the stub Transit proxy cannot accept: {error}"),
                    };
                    accepted.lock().unwrap().push(Instant::now());
                    match mode {
                        StubMode::Stall => held.push(stream),
                        StubMode::Fail => {
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(5)))
                                .unwrap();
                            let head = read_request(&mut stream);
                            if head.starts_with("POST ") && head.contains("/sign/") {
                                sign_requests.fetch_add(1, Ordering::SeqCst);
                            }
                            stream
                                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .expect("answer the sign request");
                        }
                    }
                }
            }
        });
        Self {
            accepted,
            sign_requests,
            stop,
            thread: Some(thread),
        }
    }

    /// When the stub took each connection, in order.
    fn accepted(&self) -> Vec<Instant> {
        self.accepted.lock().unwrap().clone()
    }

    /// The sign requests the stub has read.
    fn sign_requests(&self) -> usize {
        self.sign_requests.load(Ordering::SeqCst)
    }
}

impl Drop for StubTransit {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the stub Transit proxy stops");
        }
    }
}

/// Read one HTTP request, head and body, and return its head.
fn read_request(stream: &mut std::os::unix::net::UnixStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let split = loop {
        if let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break split;
        }
        let read = stream.read(&mut chunk).expect("read the request");
        assert_ne!(read, 0, "the request ended before its head did");
        raw.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| {
            value.trim().parse().expect("a content length")
        });
    while raw.len() < split + 4 + length {
        let read = stream.read(&mut chunk).expect("read the request body");
        assert_ne!(read, 0, "the request ended before its body did");
        raw.extend_from_slice(&chunk[..read]);
    }
    head
}

struct Server {
    child: Child,
    port: u16,
    /// The server's standard error: its JSON log lines.
    stderr: std::fs::File,
}

impl Server {
    /// The JSON log lines the server has written so far.
    fn log(&self) -> Vec<serde_json::Value> {
        server_output(&self.stderr)
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fixture_posture(fixture: &Fixture) -> &'static str {
    if std::fs::read_to_string(&fixture.runtime_path)
        .unwrap()
        .lines()
        .any(|line| line == "assuranceProfile: production")
    {
        "production"
    } else {
        "development"
    }
}

/// Start `serve` and wait until it answers `/health`.
fn start_server(fixture: &Fixture) -> Server {
    // Standard error goes to a file: an undrained pipe could fill and stall
    // the server.
    let stderr = tempfile::tempfile().expect("server stderr file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("serve")
        .arg("--runtime-config")
        .arg(&fixture.runtime_path)
        .args(["--posture", fixture_posture(fixture)])
        .stdout(Stdio::null())
        .stderr(stderr.try_clone().expect("server stderr handle"))
        .spawn()
        .expect("spawn registry-document-generation serve");
    let port = fixture.port();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("server status") {
            panic!(
                "server exited early with {status}:\n{}",
                server_output(&stderr)
            );
        }
        if answers_render_health(("127.0.0.1", port)) {
            return Server {
                child,
                port,
                stderr,
            };
        }
        assert!(
            Instant::now() < deadline,
            "server did not listen within 30s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Run `serve` expecting it to refuse startup; returns its exit code and
/// standard error.
/// Run serve on a fixture it must refuse, and return its exit code and
/// standard error. A serve that is still running after the deadline started
/// instead of refusing: it is stopped and the test fails rather than hangs.
fn refused_startup(fixture: &Fixture) -> (Option<i32>, String) {
    refused_startup_with_posture(fixture, fixture_posture(fixture))
}

fn refused_startup_with_posture(fixture: &Fixture, posture: &str) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("serve")
        .arg("--runtime-config")
        .arg(&fixture.runtime_path)
        .args(["--posture", posture])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn registry-document-generation serve");
    let mut pipe = child.stderr.take().expect("serve stderr");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        pipe.read_to_string(&mut text).expect("read serve stderr");
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("serve status") {
            break status;
        }
        if Instant::now() > deadline {
            child.kill().expect("stop serve");
            child.wait().expect("serve stops");
            panic!("serve started instead of refusing its runtime");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    (status.code(), reader.join().expect("stderr reader"))
}

/// The `file:line:` a diagnostic placed at a member of `file` starts with:
/// the first line that starts with `member` after the first that starts
/// with `after`, both ignoring indentation.
fn position_in(file: &Path, after: &str, member: &str) -> String {
    let text = std::fs::read_to_string(file).expect("the file reads");
    let lines: Vec<&str> = text.lines().map(str::trim_start).collect();
    let from = lines
        .iter()
        .position(|line| line.starts_with(after))
        .expect("the anchor line is in the file");
    let line = from
        + lines[from..]
            .iter()
            .position(|line| line.starts_with(member))
            .expect("the member is in the file")
        + 1;
    format!("{}:{line}:", file.display())
}

/// [`position_in`] the fixture's runtime file, under the seal `ministry`.
fn seal_member_position(fixture: &Fixture, member: &str) -> String {
    position_in(&fixture.runtime_path, "ministry:", member)
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&self.body)))
    }
}

fn request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(360)))
        .unwrap();
    let mut wire =
        format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (name, value) in headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status");
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn post(server: &Server, route: &str, token: &str, accept: &str) -> Reply {
    let bearer = format!("Bearer {token}");
    request(
        server.port,
        "POST",
        route,
        &[
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/json"),
            ("Accept", accept),
        ],
        Some(NOTICE_BODY),
    )
}

fn seal_json(fixture: &Fixture, server: &Server) -> serde_json::Value {
    let reply = post(
        server,
        "/v1/seal/notice",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/json",
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    reply.json()
}

// ----- The first revision, rendered independently -----

/// The notice as the seal route's worker renders it, rendered here in
/// process from the same package: the exact first revision a sealed file
/// must start with.
fn first_revision(fixture: &Fixture) -> registry_document_generation::Rendered {
    first_revision_of(fixture, "notice")
}

/// [`first_revision`] for the document type `id`.
fn first_revision_of(fixture: &Fixture, id: &str) -> registry_document_generation::Rendered {
    let root = fixture.home.join("package");
    let verified = registry_platform_config::package::verify_package(
        &root,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect("shared package envelope");
    let bundle =
        registry_document_generation::Bundle::load_package(&root, &verified).expect("package");
    let document = bundle.document(id).expect("the document type").clone();
    let body: serde_json::Value = serde_json::from_str(NOTICE_BODY).unwrap();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: body["data"].clone(),
        assets: std::collections::BTreeMap::new(),
        issued_at: chrono::DateTime::parse_from_rfc3339(body["issuedAt"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc),
    };
    let signing = registry_document_generation::envelope::SigningPayload {
        signer_name: Some(TEST_SEAL_ORGANIZATION.to_owned()),
        test_only: true,
    };
    registry_document_generation::render::render_for_sealing(
        &bundle,
        &document,
        &request,
        &signing,
        false,
        registry_document_generation::DEFAULT_MAX_OUTPUT_BYTES,
    )
    .expect("the first revision renders")
}

// ----- Tests -----

#[test]
fn a_b_t_seal_verifies_over_its_byte_ranges_and_carries_its_timestamp() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let body = seal_json(&fixture, &server);
    let pdf = base64_decode(body["pdfBase64"].as_str().unwrap());
    assert!(body.get("pdfSha256").is_none(), "{body}");
    assert!(body.get("pdfDigest").is_none(), "{body}");
    assert_eq!(body["signedFileDigest"], sha256_digest(&pdf));
    assert_eq!(body["documentVersion"], "notice v2");
    assert_eq!(body["warnings"], serde_json::json!([]));
    assert_eq!(body["seal"]["id"], "ministry");
    assert_eq!(body["seal"]["level"], "B-T");

    let expected = first_revision(&fixture);
    assert!(
        pdf.starts_with(&expected.pdf),
        "the sealed file starts with the exact first revision"
    );
    assert_eq!(
        body["documentDigest"],
        format!("sha256:{}", expected.pdf_sha256),
        "documentDigest is the first revision"
    );
    assert_eq!(
        body["dataDigest"],
        format!("sha256:{}", expected.data_sha256)
    );
    // A client holding only `document-generation:seal` pins the package from the answer,
    // in the form `package.expectedDigest` takes.
    assert_eq!(
        body["packageDigest"],
        format!("sha256:{}", expected.bundle_hash)
    );
    for old in [
        "documentSha256",
        "signedFileSha256",
        "dataSha256",
        "bundleHash",
    ] {
        assert!(body.get(old).is_none(), "{old}: {body}");
    }
    let signed = read_signed_file(&pdf, expected.pdf.len());
    let parts = [
        signed.signed_parts[0].as_slice(),
        signed.signed_parts[1].as_slice(),
    ];
    let verified = verify_detached_signature(&signed.cms_der, &parts).expect("the CMS verifies");
    assert_eq!(
        body["seal"]["certificateDigest"],
        format!("sha256:{}", verified.signer_fingerprint)
    );
    assert!(body["seal"].get("certificateSha256").is_none(), "{body}");
    let gen_time = verified
        .timestamp_gen_time
        .expect("B-T carries a timestamp");
    let reported = time::OffsetDateTime::parse(
        body["seal"]["timestampedAt"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(reported, gen_time);
    assert_eq!(tsa.requests.load(Ordering::SeqCst), 1, "one attempt");
    assert_eq!(
        tsa.content_types.lock().unwrap().as_slice(),
        ["application/timestamp-query"]
    );
    assert_eq!(
        tsa.wire.lock().unwrap().as_slice(),
        ["POST /tsr HTTP/1.1 accept=application/timestamp-reply user-agent=registry-document-generation"],
        "the exact RFC 3161 request"
    );

    // The first revision is byte-stable on the seal route.
    let again = seal_json(&fixture, &server);
    assert_eq!(again["documentDigest"], body["documentDigest"]);
    let again_pdf = base64_decode(again["pdfBase64"].as_str().unwrap());
    assert!(again_pdf.starts_with(&expected.pdf));
}

#[test]
fn the_pdf_representation_carries_the_seal_in_headers() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let reply = post(
        &server,
        "/v1/seal/notice",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/pdf",
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(reply.header("content-type"), Some("application/pdf"));
    let expected = first_revision(&fixture);
    assert!(reply.body.starts_with(&expected.pdf));
    let signed_file_digest = sha256_digest(&reply.body);
    assert_eq!(
        reply.header("x-registry-document-digest"),
        Some(format!("sha256:{}", expected.pdf_sha256).as_str())
    );
    assert_eq!(
        reply.header("x-registry-signed-file-digest"),
        Some(signed_file_digest.as_str())
    );
    assert_eq!(
        reply.header("x-registry-data-digest"),
        Some(format!("sha256:{}", expected.data_sha256).as_str())
    );
    assert_eq!(reply.header("x-registry-seal-id"), Some("ministry"));
    assert_eq!(reply.header("x-registry-seal-level"), Some("B-T"));
    assert!(reply
        .header("x-registry-certificate-digest")
        .is_some_and(|digest| digest.starts_with("sha256:")));
    assert!(reply.header("x-registry-timestamped-at").is_some());
    assert_eq!(reply.header("x-registry-warning-count"), Some("0"));
    assert_eq!(
        reply.header("x-registry-document-version"),
        Some("notice v2")
    );
    assert_eq!(
        reply.header("x-registry-package-digest"),
        Some(format!("sha256:{}", expected.bundle_hash).as_str())
    );
    for old in [
        "x-registry-pdf-sha256",
        "x-registry-pdf-digest",
        "x-registry-document-sha256",
        "x-registry-signed-file-sha256",
        "x-registry-data-sha256",
        "x-registry-bundle-hash",
        "x-registry-certificate-sha256",
    ] {
        assert!(reply.header(old).is_none(), "{old}");
    }
}

/// The OpenAPI document declares exactly the headers and JSON members a
/// timestamped test-only seal answers with, the optional ones included.
#[test]
fn the_openapi_document_declares_what_the_seal_route_answers() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let pdf = post(
        &server,
        "/v1/seal/notice",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/pdf",
    );
    assert_eq!(pdf.status, 200);
    let json = seal_json(&fixture, &server);
    let reply = request(server.port, "GET", "/openapi.json", &[], None);
    let contract = include_bytes!(
        "../../../products/document-generation/generated/registry-document-generation.openapi.json"
    );
    assert_eq!(reply.body.as_slice(), contract);
    let openapi = reply.json();
    let operation = &openapi["paths"]["/v1/seal/{documentType}"]["post"];
    assert!(operation["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|parameter| {
            parameter["name"] == "documentType"
                && parameter["in"] == "path"
                && parameter["required"] == true
        }));
    let answer = &operation["responses"]["200"];
    let declared: BTreeSet<String> = answer["headers"]
        .as_object()
        .expect("declared headers")
        .keys()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let sent: BTreeSet<String> = pdf
        .headers
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| name.starts_with("x-registry-"))
        .collect();
    assert_eq!(declared, sent, "the PDF answer's headers");
    let schema = &answer["content"]["application/json"]["schema"];
    let names = |object: &serde_json::Value| -> BTreeSet<String> {
        object
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(
        names(&schema["properties"]),
        names(&json),
        "the JSON answer's members"
    );
    assert_eq!(
        names(&schema["properties"]["seal"]["properties"]),
        names(&json["seal"]),
        "the seal member's members"
    );
    assert!(
        !answer.to_string().contains("\"deprecated\""),
        "the seal route deprecates nothing"
    );
}

#[test]
fn a_b_b_seal_is_the_named_choice_and_carries_no_timestamp() {
    let fixture = sealed(None);
    let server = start_server(&fixture);
    let body = seal_json(&fixture, &server);
    assert_eq!(body["seal"]["level"], "B-B");
    assert!(body["seal"].get("timestampedAt").is_none(), "{body}");
    let pdf = base64_decode(body["pdfBase64"].as_str().unwrap());
    let expected = first_revision(&fixture);
    assert!(pdf.starts_with(&expected.pdf));
    assert_eq!(
        body["documentDigest"],
        format!("sha256:{}", expected.pdf_sha256)
    );
    assert_eq!(body["signedFileDigest"], sha256_digest(&pdf));
    let signed = read_signed_file(&pdf, expected.pdf.len());
    let parts = [
        signed.signed_parts[0].as_slice(),
        signed.signed_parts[1].as_slice(),
    ];
    let verified = verify_detached_signature(&signed.cms_der, &parts).expect("the CMS verifies");
    assert_eq!(verified.timestamp_gen_time, None);
    assert_eq!(
        body["seal"]["certificateDigest"],
        format!("sha256:{}", verified.signer_fingerprint)
    );
}

#[test]
fn the_signing_member_reaches_the_template_only_on_the_seal_route() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let sealed_body = seal_json(&fixture, &server);
    let sealed_envelope = PLAIN_ENVELOPE.replace(
        r#""labels":{}}"#,
        &format!(
            r#""labels":{{}},"signing":{{"mode":"seal","signerName":"{TEST_SEAL_ORGANIZATION}","testOnly":true}}}}"#
        ),
    );
    assert_eq!(
        sealed_body["dataDigest"],
        sha256_digest(sealed_envelope.as_bytes()),
        "the seal route's envelope carries the signing member, test flag set"
    );
    let plain = post(
        &server,
        "/v1/render/notice",
        &fixture.token("document-generation:render", OTHER_CLIENT),
        "application/json",
    );
    assert_eq!(
        plain.status,
        200,
        "{}",
        String::from_utf8_lossy(&plain.body)
    );
    assert_eq!(
        plain.json()["dataDigest"],
        sha256_digest(PLAIN_ENVELOPE.as_bytes()),
        "the plain route's envelope has no signing member"
    );
}

/// `compile --preview-seal` renders exactly the first revision the seal
/// route signs, so a template's sealed variant can be checked offline.
#[test]
fn compile_preview_seal_renders_the_seal_routes_first_revision() {
    let fixture = sealed(None);
    let server = start_server(&fixture);
    let body = seal_json(&fixture, &server);
    drop(server);
    let request: serde_json::Value = serde_json::from_str(NOTICE_BODY).unwrap();
    let data = fixture.home.join("data.json");
    std::fs::write(&data, request["data"].to_string()).unwrap();
    let compiled = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["compile", "--bundle"])
        .arg(fixture.home.join("package"))
        .args(["--type", "notice", "--data"])
        .arg(&data)
        .args(["--issued-at", request["issuedAt"].as_str().unwrap()])
        .args(["--timeout", "300"])
        .args(["--preview-seal", "test-only"])
        .args(["--signer-name", TEST_SEAL_ORGANIZATION])
        .args(["--format", "json", "--output"])
        .arg(fixture.home.join("preview.pdf"))
        .output()
        .expect("run registry-document-generation compile");
    assert!(
        compiled.status.success(),
        "{}{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&compiled.stdout).unwrap();
    assert_eq!(summary["pdfDigest"], body["documentDigest"], "{summary}");
    assert_eq!(summary["dataDigest"], body["dataDigest"], "{summary}");
}

#[test]
fn the_plain_route_returns_identical_bytes_with_and_without_signing() {
    let tsa = start_tsa(TsaMode::Grant);
    let with_signing = sealed(Some(&tsa));
    let without_signing = deployment(None);
    let mut bodies = Vec::new();
    for fixture in [&with_signing, &without_signing] {
        let server = start_server(fixture);
        let reply = post(
            &server,
            "/v1/render/notice",
            &fixture.token("document-generation:render", OTHER_CLIENT),
            "application/pdf",
        );
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        bodies.push(reply.body);
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(
        tsa.requests.load(Ordering::SeqCst),
        0,
        "rendering never timestamps"
    );
}

/// The seal ids `/v1/document-types` lists, by document type: a type that names
/// no seal has no `seal` member.
fn listed_seals(fixture: &Fixture, server: &Server) -> BTreeMap<String, Option<String>> {
    let bearer = format!(
        "Bearer {}",
        fixture.token("document-generation:render", OTHER_CLIENT)
    );
    let reply = request(
        server.port,
        "GET",
        "/v1/document-types",
        &[("Authorization", bearer.as_str())],
        None,
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    reply.json()["documentTypes"]
        .as_array()
        .expect("documents")
        .iter()
        .map(|document| {
            (
                document["id"].as_str().unwrap().to_owned(),
                document
                    .get("seal")
                    .map(|seal| seal.as_str().unwrap().to_owned()),
            )
        })
        .collect()
}

/// A caller learns which document types the seal route takes from
/// `/v1/document-types`, and only where the deployment serves seals.
#[test]
fn the_document_list_names_each_served_seal() {
    let fixture = sealed(None);
    let server = start_server(&fixture);
    let ministry = Some("ministry".to_owned());
    assert_eq!(
        listed_seals(&fixture, &server),
        BTreeMap::from([
            ("accessible".to_owned(), ministry.clone()),
            ("archive".to_owned(), ministry.clone()),
            ("archive-1a".to_owned(), ministry.clone()),
            ("archive-1b".to_owned(), ministry.clone()),
            ("archive-2a".to_owned(), ministry.clone()),
            ("archive-2u".to_owned(), ministry.clone()),
            ("archive-3a".to_owned(), ministry.clone()),
            ("archive-3b".to_owned(), ministry.clone()),
            ("archive-3u".to_owned(), ministry.clone()),
            ("archive-4".to_owned(), ministry.clone()),
            ("archive-4e".to_owned(), ministry.clone()),
            ("archive-4f".to_owned(), ministry.clone()),
            ("letter".to_owned(), None),
            ("notice".to_owned(), ministry),
        ])
    );
    drop(server);

    let unsealed = deployment(None);
    let server = start_server(&unsealed);
    assert!(
        listed_seals(&unsealed, &server)
            .values()
            .all(Option::is_none),
        "without signing no document type is sealable"
    );
}

#[test]
fn explicit_unrestricted_clients_are_logged_and_reported_but_absent_from_readiness() {
    let fixture = transit_sealed();
    let text = std::fs::read_to_string(&fixture.runtime_path)
        .unwrap()
        .replace(
            &format!("allowedClients: [{OTHER_CLIENT}, {SEAL_CLIENT}]"),
            "allowedClients: unrestricted",
        );
    std::fs::write(&fixture.runtime_path, text).unwrap();

    let server = start_server(&fixture);
    let pointer = "/authentication/oidc/issuers/main/allowedClients";
    assert!(
        server.log().iter().any(|event| event["fields"]["message"]
            == "explicit production setting in use"
            && event["fields"]["pointer"] == pointer),
        "{:?}",
        server.log()
    );
    let ready = request(server.port, "GET", "/ready", &[], None).json();
    assert_eq!(ready["posture"], "production");
    assert!(!ready.to_string().contains(pointer));
    assert!(ready.get("explicitProductionSettings").is_none());

    let check = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--runtime-config"])
        .arg(&fixture.runtime_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
    let report: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["explicitProductionSettings"][0]["pointer"], pointer);
    assert_eq!(report["warnings"], 0);

    let human = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--runtime-config"])
        .arg(&fixture.runtime_path)
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(
        text.contains(&format!(
            "Explicit production setting platform.posture.unrestricted-clients at {pointer}."
        )),
        "{text}"
    );
}

#[test]
fn without_signing_the_seal_route_and_signing_readiness_do_not_exist() {
    let fixture = deployment(None);
    let (exit, stderr) = refused_startup_with_posture(&fixture, "production");
    assert_eq!(exit, Some(20), "{stderr}");
    for expected in [
        "document-generation.posture.seals-not-served",
        "/signing",
        "notice",
        "Configure signing.seals",
        "REGISTRY_STACK_POSTURE=development",
    ] {
        assert!(stderr.contains(expected), "{stderr}");
    }
    let server = start_server(&fixture);
    let reply = post(
        &server,
        "/v1/seal/notice",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/json",
    );
    assert_eq!(reply.status, 404);
    assert_eq!(reply.json()["code"], "document-generation.not-found");
    let ready = request(server.port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 200);
    assert_eq!(
        ready.json(),
        serde_json::json!({"status":"ready","posture":"development","developmentSettings":[{"code":"document-generation.posture.seals-not-served","pointer":"/signing"}]})
    );
    let openapi = request(server.port, "GET", "/openapi.json", &[], None).json();
    assert!(openapi["paths"].get("/v1/seal/{documentType}").is_none());
}

#[test]
fn development_logs_the_seals_not_served_setting_once() {
    let fixture = deployment(None);
    let server = start_server(&fixture);
    let log = server.log();
    let mentions = log
        .iter()
        .filter(|event| {
            event["fields"]["error_code"] == "document-generation.posture.seals-not-served"
                || event["fields"]["code"] == "document-generation.posture.seals-not-served"
        })
        .count();
    assert_eq!(mentions, 1, "{log:?}");
}

#[test]
fn production_startup_reports_runtime_and_package_posture_together() {
    let fixture = deployment(None);
    let runtime = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    std::fs::write(
        &fixture.runtime_path,
        format!("{runtime}assuranceProfile: local\n"),
    )
    .unwrap();
    let (exit, stderr) = refused_startup_with_posture(&fixture, "production");
    assert_eq!(exit, Some(20), "{stderr}");
    assert!(
        stderr.contains("document-generation.posture.local-assurance"),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.posture.seals-not-served"),
        "{stderr}"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--runtime-config"])
        .arg(&fixture.runtime_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{report}");
    for (code, path) in [
        (
            "document-generation.posture.local-assurance",
            "/assuranceProfile",
        ),
        ("document-generation.posture.seals-not-served", "/signing"),
    ] {
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| diagnostic["code"] == code && diagnostic["path"] == path),
            "{report}"
        );
    }
}

#[test]
fn library_runtime_checks_verify_the_configured_bundle() {
    use registry_document_generation::runtime::{
        check_runtime, check_runtime_only, check_runtime_with_bundle,
    };
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let fixture = deployment(None);
    let production = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    };
    for check in [
        check_runtime(&fixture.runtime_path, false, None),
        check_runtime_with_bundle(&fixture.runtime_path, false, None, None, production),
    ] {
        assert!(
            check.diagnostics.iter().any(|finding| {
                finding.code == "document-generation.posture.seals-not-served"
                    && finding.path == "/signing"
            }),
            "{:?}",
            check.diagnostics
        );
    }
    let package_root = fixture.runtime_path.parent().unwrap().join("package");
    std::fs::write(package_root.join("SHA256SUMS"), "invalid checksum manifest").unwrap();
    let configured = check_runtime(&fixture.runtime_path, false, None);
    assert!(configured.diagnostics.iter().any(|finding| {
        finding.code == "document-generation.runtime.package-refused"
            && finding.path == "/package/root"
    }));
    let check = check_runtime_only(&fixture.runtime_path, false, None, production);
    assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
}

#[test]
fn runtime_check_reports_the_configured_packages_seals_without_bundle_flag() {
    let fixture = deployment(None);
    let check = || {
        let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["check", "--runtime-config"])
            .arg(&fixture.runtime_path)
            .args(["--format", "json"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), report)
    };
    let (exit, report) = check();
    assert_eq!(exit, Some(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "document-generation.posture.seals-not-served"),
        "{report}"
    );

    let package = fixture.home.join("package");
    std::fs::rename(&package, fixture.home.join("other-package")).unwrap();
    let (exit, report) = check();
    assert_eq!(exit, Some(0), "{report}");

    std::fs::create_dir(&package).unwrap();
    let production = registry_platform_config::declared_from(None, None).unwrap();
    let runtime_only = registry_document_generation::runtime::check_runtime_only(
        &fixture.runtime_path,
        false,
        None,
        production,
    );
    assert!(
        runtime_only.diagnostics.is_empty(),
        "{:?}",
        runtime_only.diagnostics
    );
    let (exit, report) = check();
    assert_eq!(exit, Some(1), "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "document-generation.runtime.package-refused"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/package/root");
}

#[cfg(unix)]
#[test]
fn runtime_check_reports_an_unreadable_configured_package() {
    let fixture = deployment(None);
    let package = fixture.home.join("package");
    std::fs::rename(&package, fixture.home.join("other-package")).unwrap();
    std::os::unix::fs::symlink(&package, &package).unwrap();
    assert!(package.try_exists().is_err());

    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--runtime-config"])
        .arg(&fixture.runtime_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(3), "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "document-generation.runtime.package-refused"
    );
    assert_eq!(report["diagnostics"][0]["path"], "/package/root");
}

#[test]
fn posture_is_logged_and_combination_refused_before_authentication_starts() {
    let fixture = deployment(None);
    // Authentication cannot start without its key set. The posture block and
    // the seals refusal come first, so they are what an operator reads.
    std::fs::remove_file(fixture.home.join("jwks.json")).unwrap();
    let (exit, stderr) = refused_startup_with_posture(&fixture, "production");
    assert_eq!(exit, Some(20), "{stderr}");
    assert!(stderr.contains("posture declared"), "{stderr}");
    assert!(
        stderr.contains("document-generation.posture.seals-not-served"),
        "{stderr}"
    );
}

#[test]
fn readiness_reports_each_seal_and_never_requests_a_timestamp() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    for _ in 0..3 {
        let ready = request(server.port, "GET", "/ready", &[], None);
        assert_eq!(ready.status, 200);
        assert_eq!(
            ready.json(),
            serde_json::json!({"status":"ready","posture":"development","developmentSettings":[{"code":"document-generation.posture.local-assurance","pointer":"/assuranceProfile"}],"signing":{"ministry":{"status":"ready","testOnly":true}}})
        );
    }
    assert_eq!(tsa.requests.load(Ordering::SeqCst), 0);
    let openapi = request(server.port, "GET", "/openapi.json", &[], None).json();
    let seal = &openapi["paths"]["/v1/seal/{documentType}"]["post"];
    assert!(seal["security"][0]["bearerAuth"].is_array());
    for status in ["200", "400", "401", "403", "429", "502", "503"] {
        assert!(seal["responses"].get(status).is_some(), "{status}");
    }
}

#[test]
fn render_stays_ready_while_an_expired_seal_is_unavailable() {
    let tsa = start_tsa(TsaMode::Grant);
    let pki = seal_pki();
    let expired = pki
        .issue_seal_with(SigningAlgorithm::Es256, |params| {
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(30);
            params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        })
        .unwrap();
    let fixture = deployment(Some(SealSpec {
        tsa_url: Some(format!("http://127.0.0.1:{}/tsr", tsa.port)),
        seal: expired,
        key_of: None,
    }));
    let server = start_server(&fixture);
    let ready = request(server.port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 200, "render stays ready");
    assert_eq!(
        ready.json(),
        serde_json::json!({"status":"ready","posture":"development","developmentSettings":[{"code":"document-generation.posture.local-assurance","pointer":"/assuranceProfile"}],"signing":{"ministry":{"status":"not-ready","reason":"certificate-expired","testOnly":true}}})
    );
    let plain = post(
        &server,
        "/v1/render/notice",
        &fixture.token("document-generation:render", OTHER_CLIENT),
        "application/pdf",
    );
    assert_eq!(plain.status, 200);
    let refused = post(
        &server,
        "/v1/seal/notice",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/json",
    );
    assert_eq!(refused.status, 503);
    let problem = refused.json();
    assert_eq!(
        problem["code"],
        "document-generation.seal-certificate-invalid"
    );
    assert_eq!(
        problem["type"],
        "https://render.registrystack.org/problems/seal-certificate-invalid"
    );
    assert!(problem["detail"].as_str().unwrap().contains("expired"));
    assert_eq!(tsa.requests.load(Ordering::SeqCst), 0);
}

/// The startup warnings `serve` logs about seal `ministry`, by message.
fn seal_startup_warnings(server: &Server, message: &str) -> Vec<serde_json::Value> {
    server
        .log()
        .into_iter()
        .filter(|line| {
            line["level"] == "WARN"
                && line["fields"]["seal_id"] == "ministry"
                && line["fields"]["message"] == message
        })
        .collect()
}

#[test]
fn serve_warns_at_startup_about_a_seal_that_cannot_sign_or_expires_soon() {
    let pki = seal_pki();
    let deployment_with = |not_before_days: i64, not_after_days: i64| {
        let seal = pki
            .issue_seal_with(SigningAlgorithm::Es256, |params| {
                let now = time::OffsetDateTime::now_utc();
                params.not_before = now + time::Duration::days(not_before_days);
                params.not_after = now + time::Duration::days(not_after_days);
            })
            .unwrap();
        deployment(Some(SealSpec {
            tsa_url: None,
            seal,
            key_of: None,
        }))
    };
    for (fixture, reason) in [
        (deployment_with(-30, -1), "certificate-expired"),
        (deployment_with(2, 400), "certificate-not-yet-valid"),
    ] {
        let server = start_server(&fixture);
        let unavailable = seal_startup_warnings(&server, "seal unavailable");
        assert_eq!(unavailable.len(), 1, "{reason}");
        assert_eq!(unavailable[0]["fields"]["reason"], reason);
        assert!(seal_startup_warnings(&server, "seal certificate expiring").is_empty());
    }

    let expiring = deployment_with(-30, 10);
    let server = start_server(&expiring);
    assert_eq!(
        seal_startup_warnings(&server, "seal certificate expiring").len(),
        1
    );
    assert!(seal_startup_warnings(&server, "seal unavailable").is_empty());

    let healthy = deployment_with(-1, 400);
    let server = start_server(&healthy);
    assert!(seal_startup_warnings(&server, "seal unavailable").is_empty());
    assert!(seal_startup_warnings(&server, "seal certificate expiring").is_empty());
    assert!(seal_startup_warnings(&server, PURPOSE_WARNING).is_empty());
}

const PURPOSE_WARNING: &str = "seal certificate purpose excludes document signing";

/// A seal certificate whose extended key usage names only other purposes
/// still seals, but validators such as Acrobat flag the signer, so `serve`
/// says so once at startup.
#[test]
fn serve_warns_at_startup_about_a_seal_certificate_not_meant_for_documents() {
    let seal = seal_pki()
        .issue_seal_with(SigningAlgorithm::Es256, |params| {
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        })
        .unwrap();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal,
        key_of: None,
    }));
    let server = start_server(&fixture);
    assert_eq!(seal_startup_warnings(&server, PURPOSE_WARNING).len(), 1);
    assert_eq!(seal_json(&fixture, &server)["seal"]["id"], "ministry");
}

#[test]
fn each_authorization_refusal_has_its_own_problem() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let cases = [
        (
            fixture.token("document-generation:render", SEAL_CLIENT),
            "/v1/seal/notice",
            403,
            "document-generation.forbidden",
            "document-generation:seal",
        ),
        (
            fixture.token("document-generation:seal", SEAL_CLIENT),
            "/v1/render/notice",
            403,
            "document-generation.forbidden",
            "document-generation:render",
        ),
        (
            fixture.token("document-generation:seal", OTHER_CLIENT),
            "/v1/seal/notice",
            403,
            "document-generation.seal-client-not-allowed",
            "not allowed",
        ),
        (
            fixture.token("document-generation:seal", SEAL_CLIENT),
            "/v1/seal/letter",
            400,
            "document-generation.document-not-sealable",
            "declares no seal",
        ),
        (
            fixture.token("document-generation:seal", SEAL_CLIENT),
            "/v1/seal/missing",
            400,
            "document-generation.unknown-document",
            "The request was refused",
        ),
    ];
    for (token, route, status, code, guidance) in cases {
        let reply = post(&server, route, &token, "application/json");
        assert_eq!(reply.status, status, "{route} {code}");
        let problem = reply.json();
        assert_eq!(problem["code"], code, "{problem}");
        assert!(
            problem["detail"].as_str().unwrap().contains(guidance),
            "{problem}"
        );
    }
    assert_eq!(
        tsa.requests.load(Ordering::SeqCst),
        0,
        "no refusal reaches the authority"
    );
    drop(server);
    let audit = fixture.audit();
    let refused: Vec<&str> = audit
        .iter()
        .filter_map(|entry| entry["record"]["problem"].as_str())
        .collect();
    assert_eq!(
        refused,
        [
            "forbidden",
            "forbidden",
            "seal-client-not-allowed",
            "document-not-sealable",
            "unknown-document"
        ]
    );
}

#[test]
fn the_shared_api_key_never_seals() {
    let pki = seal_pki();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
        key_of: None,
    }));
    write_secret(
        &fixture.home.join("api.key"),
        "test-key-0123456789abcdef0123456789abcdef",
    );
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let start = text.find("  oidc:").unwrap();
    let end = text.find(LIMITS).unwrap();
    let text = format!(
        "{}  apiKeyRef: secret:file/api.key\n{}",
        &text[..start],
        &text[end..]
    );
    std::fs::write(&fixture.runtime_path, text).unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.signing-requires-oidc"),
        "{stderr}"
    );
}

#[test]
fn a_key_that_does_not_match_its_certificate_refuses_startup_by_position() {
    let pki = seal_pki();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
        key_of: Some(pki.issue_seal(SigningAlgorithm::Es256).unwrap()),
    }));
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-key-mismatch"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/signer/privateKeyRef"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&seal_member_position(&fixture, "privateKeyRef:")),
        "{stderr}"
    );
    for value in [TEST_SEAL_ORGANIZATION, "Registry Stack Test Seal"] {
        assert!(!stderr.contains(value), "no certificate subject: {stderr}");
    }
}

// ----- A production seal, signing through Transit -----

#[test]
fn a_production_seal_signs_through_its_transit_key() {
    let fixture = transit_sealed();
    let server = start_server(&fixture);
    assert_eq!(
        fixture.transit_signatures(),
        1,
        "startup signs once, to test the key"
    );
    let body = seal_json(&fixture, &server);
    let pdf = base64_decode(body["pdfBase64"].as_str().unwrap());
    let expected = first_revision(&fixture);
    let signed = read_signed_file(&pdf, expected.pdf.len());
    let parts = [
        signed.signed_parts[0].as_slice(),
        signed.signed_parts[1].as_slice(),
    ];
    let verified = verify_detached_signature(&signed.cms_der, &parts).expect("the CMS verifies");
    assert_eq!(
        body["seal"]["certificateDigest"],
        format!("sha256:{}", verified.signer_fingerprint)
    );
    assert_eq!(fixture.transit_signatures(), 2, "the seal signed once");
    assert!(
        !fixture.home.join("seal.jwk").exists(),
        "a Transit seal has no key file"
    );
}

#[test]
fn a_production_runtime_never_signs_with_a_key_file() {
    let fixture = sealed(None);
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let production = text.replacen(
        "assuranceProfile: local\n",
        "assuranceProfile: production\n",
        1,
    );
    assert_ne!(production, text);
    std::fs::write(&fixture.runtime_path, production).unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.signer-assurance-mismatch"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/signer/type"),
        "{stderr}"
    );
}

#[test]
fn a_transit_key_the_certificate_does_not_certify_refuses_startup_by_position() {
    let pki = seal_pki();
    let fixture = deployment_signed_by(
        Some(SealSpec {
            tsa_url: None,
            seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
            key_of: Some(pki.issue_seal(SigningAlgorithm::Es256).unwrap()),
        }),
        Signer::Transit,
    );
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-key-mismatch"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/signer/keyName"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&seal_member_position(&fixture, "keyName:")),
        "{stderr}"
    );
    assert!(
        stderr.contains("keygen --transit-unix-socket-path"),
        "{stderr}"
    );
    assert_eq!(
        fixture.transit_signatures(),
        1,
        "only the startup self-test signed"
    );
}

#[test]
fn a_transit_proxy_that_is_not_running_refuses_startup_by_position() {
    let mut fixture = transit_sealed();
    fixture.stop_transit();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-transit-unavailable"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/signer/unixSocketPath"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&seal_member_position(&fixture, "unixSocketPath:")),
        "{stderr}"
    );
    assert!(
        !stderr.contains(&fixture.home.join("transit.sock").display().to_string()),
        "the refusal names the member, not its value: {stderr}"
    );
}

/// The seal's `/ready` entry.
fn seal_readiness(server: &Server) -> serde_json::Value {
    request(server.port, "GET", "/ready", &[], None).json()["signing"]["ministry"].clone()
}

#[test]
fn a_transit_seal_is_unavailable_while_its_proxy_is_down_and_recovers_without_a_restart() {
    let mut fixture = transit_sealed();
    let server = start_server(&fixture);
    seal_json(&fixture, &server);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);

    fixture.stop_transit();
    let failed = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(failed.status, 503);
    assert_eq!(
        failed.json()["code"],
        "document-generation.signing-unavailable"
    );
    let refused = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(refused.status, 503);
    assert_eq!(
        refused.json()["code"],
        "document-generation.signing-unavailable"
    );
    let ready = request(server.port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 200, "render stays ready");
    assert_eq!(
        ready.json()["signing"]["ministry"],
        serde_json::json!({"status": "not-ready", "reason": "signer-not-ready"})
    );
    let plain = post(
        &server,
        "/v1/render/notice",
        &fixture.token("document-generation:render", OTHER_CLIENT),
        "application/pdf",
    );
    assert_eq!(plain.status, 200, "plain rendering is unaffected");

    fixture.restart_transit();
    // `/ready` starts a probe and never waits for it, so the recovery shows
    // on a later call.
    let deadline = Instant::now() + Duration::from_secs(60);
    while seal_readiness(&server) != serde_json::json!({"status": "ready"}) {
        assert!(
            Instant::now() < deadline,
            "no readiness probe found the proxy back"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fixture.transit_signatures(), 1, "the probe's signature");
    seal_json(&fixture, &server);
    assert_eq!(fixture.transit_signatures(), 2);

    // A seal request probes too, so sealing recovers with no `/ready` call
    // once the spacing after the last failed probe has passed.
    fixture.stop_transit();
    for _ in 0..2 {
        let refused = post(&server, "/v1/seal/notice", &token, "application/json");
        assert_eq!(refused.status, 503);
    }
    fixture.restart_transit();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let reply = post(&server, "/v1/seal/notice", &token, "application/json");
        if reply.status == 200 {
            break;
        }
        assert_eq!(
            reply.status,
            503,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        assert!(Instant::now() < deadline, "sealing did not recover");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        fixture.transit_signatures(),
        2,
        "the probe's signature and the seal's"
    );
}

/// `/ready` never waits on Transit. Against a proxy that takes the
/// connection and never answers, it answers at once with the seal not
/// ready while one probe waits out its attempt in the background. A seal
/// request meanwhile starts no second probe, and SIGTERM neither waits for
/// the probe nor panics.
#[test]
fn ready_answers_at_once_while_a_probe_waits_on_a_stalled_transit_proxy() {
    // Far below the attempt a call that waited on the proxy would take.
    const WITHOUT_WAITING: Duration = Duration::from_millis(ATTEMPT_MILLISECONDS / 3);

    let mut fixture = transit_sealed();
    let mut server = start_server(&fixture);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);

    // A refused connection fails the next seal at once and turns the signer
    // not ready; then the proxy comes back stalled.
    fixture.stop_transit();
    let failed = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(failed.status, 503);
    let stub = fixture.replace_transit(StubMode::Stall);

    let polling = Instant::now();
    let mut answered = 0;
    while polling.elapsed() < Duration::from_millis(1500) {
        let asked = Instant::now();
        let ready = request(server.port, "GET", "/ready", &[], None);
        let latency = asked.elapsed();
        assert!(
            latency < WITHOUT_WAITING,
            "/ready took {latency:?} with the proxy stalled"
        );
        assert_eq!(ready.status, 200, "a seal never changes the status code");
        assert_eq!(
            ready.json()["signing"]["ministry"],
            serde_json::json!({"status": "not-ready", "reason": "signer-not-ready"})
        );
        answered += 1;
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(answered > 1, "{answered} /ready calls");
    let asked = Instant::now();
    let refused = post(&server, "/v1/seal/notice", &token, "application/json");
    assert!(
        asked.elapsed() < WITHOUT_WAITING,
        "the seal route waited {:?} on the probe in flight",
        asked.elapsed()
    );
    assert_eq!(refused.status, 503);
    assert_eq!(
        refused.json()["code"],
        "document-generation.signing-unavailable"
    );
    let accepted = stub.accepted();
    assert_eq!(
        accepted.len(),
        1,
        "one probe in flight, and nothing else reached the proxy"
    );

    Command::new("kill")
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["-TERM", &server.child.id().to_string()])
        .output()
        .expect("send SIGTERM");
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = server.child.try_wait().expect("server status") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "serve did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        accepted[0].elapsed() < Duration::from_millis(ATTEMPT_MILLISECONDS),
        "serve exited only once the probe's attempt could have timed out"
    );
    assert_eq!(status.code(), Some(0), "graceful exit");
    let output = server_output(&server.stderr);
    assert!(!output.contains("panicked"), "{output}");
    let elapsed: Vec<_> = server
        .log()
        .into_iter()
        .filter(|line| {
            line["fields"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("elapsed"))
        })
        .collect();
    assert!(elapsed.is_empty(), "the probe held the drain: {elapsed:?}");
}

/// A burst of anonymous `/ready` calls against a proxy that fails every
/// sign call sends Transit no more than one probe at a time, a second
/// after the last one ended. Each failed probe is logged without values.
#[test]
fn a_burst_of_ready_calls_sends_transit_at_most_one_probe_a_second() {
    let mut fixture = transit_sealed();
    let server = start_server(&fixture);
    let stub = fixture.replace_transit(StubMode::Fail);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);
    let failed = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(failed.status, 503);
    assert_eq!(stub.sign_requests(), 1, "the seal's own sign call");

    // The burst goes on until a probe has reached the proxy, which takes a
    // second after the seal's failed call and longer on a loaded machine.
    let burst = Instant::now();
    let callers: Vec<_> = (0..4)
        .map(|_| {
            let port = server.port;
            let sign_requests = Arc::clone(&stub.sign_requests);
            std::thread::spawn(move || {
                let mut answered = 0_usize;
                while burst.elapsed() < Duration::from_millis(1500)
                    || sign_requests.load(Ordering::SeqCst) < 2
                {
                    assert!(
                        burst.elapsed() < Duration::from_secs(60),
                        "no probe reached Transit"
                    );
                    let ready = request(port, "GET", "/ready", &[], None);
                    assert_eq!(ready.status, 200, "a seal never changes the status code");
                    answered += 1;
                }
                answered
            })
        })
        .collect();
    let answered: usize = callers
        .into_iter()
        .map(|caller| caller.join().expect("a /ready caller"))
        .sum();
    let probes = stub.sign_requests() - 1;
    let lasted = burst.elapsed();
    let most = usize::try_from(lasted.as_secs()).unwrap() + 2;
    assert!(answered >= 10, "the burst made {answered} /ready calls");
    assert!(
        (1..=most).contains(&probes),
        "{probes} probes reached Transit over {answered} /ready calls in {lasted:?}"
    );

    let socket = fixture.home.join("transit.sock").display().to_string();
    // The proxy counts a probe before the server has read the answer.
    let logged = Instant::now();
    let failure = loop {
        let failure = server
            .log()
            .into_iter()
            .find(|line| line["fields"]["message"] == "seal signer is still not ready");
        if let Some(failure) = failure {
            break failure;
        }
        assert!(
            logged.elapsed() < Duration::from_secs(60),
            "a failed probe is logged"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(failure["level"], "WARN");
    assert_eq!(failure["fields"]["seal_id"], "ministry");
    let output = server_output(&server.stderr);
    assert!(!output.contains(&socket), "the log names no socket path");
}

/// A seal key file serve cannot use names why, and the fix follows: an
/// unsafe file is not a missing one.
#[test]
fn an_unusable_key_file_names_its_reason_and_fix() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = sealed(None);
    let key_file = fixture.home.join("seal.jwk");
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-key-unreadable"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the referenced secret file is unsafe"),
        "{stderr}"
    );
    assert!(stderr.contains("chmod o-rwx"), "{stderr}");
    assert!(
        stderr.contains(&seal_member_position(&fixture, "privateKeyRef:")),
        "{stderr}"
    );

    std::fs::remove_file(&key_file).unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("the referenced secret is unavailable"),
        "{stderr}"
    );
    assert!(!stderr.contains("0400 or 0600"), "{stderr}");
    assert!(
        stderr.contains("Provide the seal's private key"),
        "{stderr}"
    );
}

#[test]
fn an_unreadable_or_invalid_chain_refuses_startup_by_position() {
    let pki = seal_pki();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
        key_of: None,
    }));
    let chain = fixture.home.join("chain.pem");
    std::fs::write(&chain, "not a certificate\n").unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-chain-invalid"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/certificateChainFile"),
        "{stderr}"
    );
    let position = seal_member_position(&fixture, "certificateChainFile:");
    assert!(stderr.contains(&position), "{stderr}");
    std::fs::remove_file(&chain).unwrap();
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-chain-unreadable"),
        "{stderr}"
    );
    assert!(stderr.contains(&position), "{stderr}");
    assert!(
        !stderr.contains(&chain.display().to_string()),
        "the message repeats no chain path: {stderr}"
    );
}

#[test]
fn a_certificate_without_a_signing_key_usage_refuses_startup() {
    let pki = seal_pki();
    let seal = pki
        .issue_seal_with(SigningAlgorithm::Es256, |params| {
            params.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment];
        })
        .unwrap();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal,
        key_of: None,
    }));
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-certificate-usage"),
        "{stderr}"
    );
}

#[test]
fn production_refuses_a_development_timestamp_authority() {
    let tsa = start_tsa(TsaMode::GrantDevelopment);
    let production = deployment_signed_by(
        Some(SealSpec {
            tsa_url: Some(tsa.url()),
            seal: seal_pki().issue_seal(SigningAlgorithm::Es256).unwrap(),
            key_of: None,
        }),
        Signer::Transit,
    );
    let development = sealed(Some(&tsa));
    for (fixture, status) in [(&production, 502), (&development, 200)] {
        let server = start_server(fixture);
        let reply = post(
            &server,
            "/v1/seal/notice",
            &fixture.token("document-generation:seal", SEAL_CLIENT),
            "application/json",
        );
        assert_eq!(reply.status, status);
        if status == 502 {
            assert_eq!(reply.json()["code"], "document-generation.timestamp-failed");
            assert!(
                server
                    .log()
                    .iter()
                    .any(|event| event["fields"]["problem"] == "timestamp-failed"
                        && event["fields"]["reason"] == "response-headers"),
                "{:?}",
                server.log()
            );
            let audit = fixture.audit();
            assert_eq!(audit[1]["record"]["reason"], "response-headers");
        } else {
            assert_eq!(reply.json()["seal"]["level"], "B-T");
        }
    }
    assert_eq!(tsa.requests.load(Ordering::SeqCst), 2);
}

#[test]
fn a_failing_timestamp_authority_fails_the_seal_naming_the_piece() {
    let closed = RefusingPort::new();
    let cases: [(Option<TsaMode>, &str, &str); 7] = [
        (None, "could not be reached", "connection-failed"),
        (Some(TsaMode::Silent), "could not be reached", "timed-out"),
        (Some(TsaMode::Reject), "refused", "not-granted"),
        (Some(TsaMode::ServerError), "refused", "http-status"),
        (
            Some(TsaMode::Garbage),
            "invalid timestamp token",
            "malformed-response",
        ),
        (
            Some(TsaMode::Unbound),
            "invalid timestamp token",
            "tsa-certificate-not-named-by-token",
        ),
        (Some(TsaMode::Oversize), "too large", "response-too-large"),
    ];
    for (mode, piece, reason) in cases {
        let tsa = mode.map(start_tsa);
        let url = match &tsa {
            Some(tsa) => tsa.url(),
            None => format!("{}/tsr", closed.origin()),
        };
        let pki = seal_pki();
        let fixture = deployment(Some(SealSpec {
            tsa_url: Some(url),
            seal: pki.issue_seal(SigningAlgorithm::Es256).unwrap(),
            key_of: None,
        }));
        if matches!(mode, Some(TsaMode::Silent)) {
            shorten_attempt(&fixture);
        }
        let server = start_server(&fixture);
        let started = Instant::now();
        let reply = post(
            &server,
            "/v1/seal/notice",
            &fixture.token("document-generation:seal", SEAL_CLIENT),
            "application/json",
        );
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "{piece}: the attempt timeout bounds the call"
        );
        assert_eq!(
            reply.status,
            502,
            "{piece}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        let problem = reply.json();
        assert_eq!(problem["code"], "document-generation.timestamp-failed");
        assert!(
            problem["detail"].as_str().unwrap().contains(piece),
            "{piece}: {problem}"
        );
        assert!(problem.get("pdfBase64").is_none());
        // The prepared file, its signature space still empty, never leaves:
        // under PDF/A-2 and PDF/A-3 it would not even be conformant.
        assert_eq!(
            reply.header("content-type"),
            Some("application/problem+json"),
            "{piece}"
        );
        assert!(find(&reply.body, b"%PDF").is_none(), "{piece}");
        if let Some(tsa) = &tsa {
            assert_eq!(tsa.requests.load(Ordering::SeqCst), 1, "{piece}: no retry");
        }
        // The operator reads the cause, value-free, in one log line.
        let log = server.log();
        let named: Vec<_> = log
            .iter()
            .filter(|line| line["fields"]["reason"] == reason)
            .collect();
        assert_eq!(named.len(), 1, "{reason}: {log:?}");
        assert_eq!(named[0]["level"], "WARN", "{reason}");
        assert_eq!(named[0]["fields"]["seal_id"], "ministry", "{reason}");
        assert_eq!(
            named[0]["fields"]["problem"], "timestamp-failed",
            "{reason}"
        );
        drop(server);
        let audit = fixture.audit();
        assert_eq!(audit.len(), 2, "{audit:?}");
        assert_eq!(audit[0]["phase"], "request");
        assert_eq!(audit[1]["phase"], "response");
        assert_eq!(audit[0]["correlation"], audit[1]["correlation"]);
        assert_eq!(audit[1]["record"]["outcome"], "refused");
        assert_eq!(audit[1]["record"]["problem"], "timestamp-failed");
        assert_eq!(audit[1]["record"]["reason"], reason, "{audit:?}");
        assert!(audit[0]["record"].get("reason").is_none());
        assert!(audit[1]["record"].get("signedFileDigest").is_none());
    }
}

/// Let the fixture's timestamp authority attempt end after two seconds.
fn shorten_attempt(fixture: &Fixture) {
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let attempt = format!("attemptTimeoutMilliseconds: {ATTEMPT_MILLISECONDS}\n");
    assert_eq!(text.matches(&attempt).count(), 1, "{text}");
    let text = text.replace(&attempt, "attemptTimeoutMilliseconds: 2000\n");
    std::fs::write(&fixture.runtime_path, text).unwrap();
}

/// Give the fixture's timestamp authority the CA bundle `reference` names.
fn with_timestamp_ca_bundle(fixture: &Fixture, reference: &str) {
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let timeout = format!("        attemptTimeoutMilliseconds: {ATTEMPT_MILLISECONDS}\n");
    assert_eq!(text.matches(&timeout).count(), 1, "{text}");
    let text = text.replace(
        &timeout,
        &format!("{timeout}        caBundleRef: {reference}\n"),
    );
    std::fs::write(&fixture.runtime_path, text).unwrap();
}

/// An authority whose TLS certificate chains to a private root is trusted
/// through the seal's `caBundleRef` alone: without it the platform's roots
/// refuse the authority and the seal fails, and with it the seal carries
/// the authority's timestamp.
#[test]
fn a_timestamp_authority_under_a_private_root_is_trusted_through_its_ca_bundle() {
    let (tsa, authority_pem) = start_tsa_under_private_ca(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let seal = |server: &Server| {
        post(
            server,
            "/v1/seal/notice",
            &fixture.token("document-generation:seal", SEAL_CLIENT),
            "application/json",
        )
    };
    let server = start_server(&fixture);
    let refused = seal(&server);
    assert_eq!(
        refused.status,
        502,
        "{}",
        String::from_utf8_lossy(&refused.body)
    );
    assert_eq!(
        refused.json()["code"],
        "document-generation.timestamp-failed"
    );
    assert!(
        tsa.content_types.lock().unwrap().is_empty(),
        "no query crosses an untrusted connection"
    );
    drop(server);

    write_secret(&fixture.home.join("tsa-ca.pem"), &authority_pem);
    with_timestamp_ca_bundle(&fixture, "secret:file/tsa-ca.pem");
    let server = start_server(&fixture);
    let sealed = seal(&server);
    assert_eq!(
        sealed.status,
        200,
        "{}",
        String::from_utf8_lossy(&sealed.body)
    );
    assert_eq!(sealed.json()["seal"]["level"], "B-T");
    assert_eq!(
        *tsa.content_types.lock().unwrap(),
        ["application/timestamp-query"],
        "one query, over the trusted connection"
    );
}

/// A CA bundle that cannot be read, or is no PEM certificate, refuses
/// startup at `caBundleRef`, in the runtime file, with the runtime's exit
/// code.
#[test]
fn an_unusable_timestamp_ca_bundle_refuses_startup_by_position() {
    let (tsa, _) = start_tsa_under_private_ca(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    with_timestamp_ca_bundle(&fixture, "secret:file/tsa-ca.pem");
    let position = seal_member_position(&fixture, "caBundleRef:");
    for (contents, code) in [
        (
            None,
            "document-generation.runtime.seal-timestamp-ca-bundle-unreadable",
        ),
        (
            Some("not a certificate\n"),
            "document-generation.runtime.seal-timestamp-ca-bundle-invalid",
        ),
    ] {
        if let Some(contents) = contents {
            write_secret(&fixture.home.join("tsa-ca.pem"), contents);
        }
        let (exit, stderr) = refused_startup(&fixture);
        assert_eq!(
            exit,
            Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
            "{stderr}"
        );
        assert!(stderr.contains(code), "{code}: {stderr}");
        assert!(
            stderr.contains("/signing/seals/ministry/timestampAuthority/caBundleRef"),
            "{stderr}"
        );
        assert!(stderr.contains(&position), "{stderr}");
    }
    assert_eq!(
        tsa.requests.load(Ordering::SeqCst),
        0,
        "startup calls no authority"
    );
}

/// A seal waiting on the timestamp authority holds no render slot, so seals
/// in flight are bounded on their own, by the render concurrency: one more
/// is refused at once as rate-limited, and a plain render still gets the
/// free slot.
#[test]
fn seals_in_flight_beyond_the_render_concurrency_are_refused_as_rate_limited() {
    let tsa = start_tsa(TsaMode::Silent);
    let fixture = sealed(Some(&tsa));
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let one_slot = text.replacen(
        "maximumConcurrentRenders: 2",
        "maximumConcurrentRenders: 1",
        1,
    );
    assert_ne!(one_slot, text);
    std::fs::write(&fixture.runtime_path, one_slot).unwrap();
    let server = start_server(&fixture);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);
    let bearer = format!("Bearer {token}");
    let port = server.port;
    let first = std::thread::spawn(move || {
        request(
            port,
            "POST",
            "/v1/seal/notice",
            &[
                ("Authorization", bearer.as_str()),
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            Some(NOTICE_BODY),
        )
    });
    let waiting = Instant::now();
    while tsa.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            waiting.elapsed() < Duration::from_secs(120),
            "the first seal never reached the authority"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let refused = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(
        refused.status,
        429,
        "{}",
        String::from_utf8_lossy(&refused.body)
    );
    assert_eq!(refused.json()["code"], "document-generation.rate-limited");
    let plain = post(
        &server,
        "/v1/render/notice",
        &fixture.token("document-generation:render", OTHER_CLIENT),
        "application/json",
    );
    assert_eq!(
        plain.status,
        200,
        "{}",
        String::from_utf8_lossy(&plain.body)
    );

    tsa.release();
    let first = first.join().expect("first seal call");
    assert_eq!(
        first.status,
        502,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    // The first seal's place is free again.
    let again = post(&server, "/v1/seal/notice", &token, "application/json");
    assert_eq!(
        again.status,
        502,
        "{}",
        String::from_utf8_lossy(&again.body)
    );
}

/// A seal waiting on the timestamp authority holds no render slot, so the
/// shutdown drain waits for the seals in flight as well as the renders: on
/// SIGTERM the server keeps answering until the seal has its answer, then
/// exits cleanly, with no elapsed grace to report.
#[test]
fn shutdown_drains_a_seal_waiting_on_the_timestamp_authority() {
    let tsa = start_tsa(TsaMode::Silent);
    let fixture = sealed(Some(&tsa));
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let grace = "shutdownGraceMilliseconds: 5000";
    assert_eq!(text.matches(grace).count(), 1, "{text}");
    let text = text.replace(grace, "shutdownGraceMilliseconds: 30000");
    std::fs::write(&fixture.runtime_path, text).unwrap();
    let mut server = start_server(&fixture);
    let bearer = format!(
        "Bearer {}",
        fixture.token("document-generation:seal", SEAL_CLIENT)
    );
    let port = server.port;
    let seal = std::thread::spawn(move || {
        request(
            port,
            "POST",
            "/v1/seal/notice",
            &[
                ("Authorization", bearer.as_str()),
                ("Content-Type", "application/json"),
                ("Accept", "application/json"),
            ],
            Some(NOTICE_BODY),
        )
    });
    let waiting = Instant::now();
    while tsa.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            waiting.elapsed() < Duration::from_secs(120),
            "the seal never reached the authority"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Command::new("kill")
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["-TERM", &server.child.id().to_string()])
        .output()
        .expect("send SIGTERM");
    // The authority holds the seal in flight until it is released, however
    // long this takes, so the drain still holds the listener open.
    std::thread::sleep(Duration::from_millis(300));
    let health = request(port, "GET", "/health", &[], None);
    assert_eq!(health.status, 200, "the drain holds the listener open");
    tsa.release();

    let sealed = seal.join().expect("seal call");
    assert_eq!(
        sealed.status,
        502,
        "{}",
        String::from_utf8_lossy(&sealed.body)
    );
    assert_eq!(
        sealed.json()["code"],
        "document-generation.timestamp-failed"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = server.child.try_wait().expect("server status") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "serve did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0), "graceful exit");
    let elapsed: Vec<_> = server
        .log()
        .into_iter()
        .filter(|line| {
            line["fields"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("elapsed"))
        })
        .collect();
    assert!(elapsed.is_empty(), "{elapsed:?}");
}

/// The drain waits for a seal in flight for the grace only: a seal whose
/// authority attempt outlasts the whole shutdown window is reported, then
/// abandoned at the bound, and `serve` still exits cleanly.
#[test]
fn shutdown_with_a_seal_in_flight_is_bounded_by_the_grace() {
    let tsa = start_tsa(TsaMode::Silent);
    let fixture = sealed(Some(&tsa));
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    // A one-second grace (the least allowed) gives a two-second window; the
    // seal's attempt outlasts both.
    let tightened = text.replacen(
        "shutdownGraceMilliseconds: 5000",
        "shutdownGraceMilliseconds: 1000",
        1,
    );
    assert!(tightened.contains("shutdownGraceMilliseconds: 1000"));
    std::fs::write(&fixture.runtime_path, tightened).unwrap();
    let mut server = start_server(&fixture);
    let bearer = format!(
        "Bearer {}",
        fixture.token("document-generation:seal", SEAL_CLIENT)
    );
    let port = server.port;
    // The seal is abandoned, so its call ends without an answer; the thread
    // only holds the request open.
    std::thread::spawn(move || {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
            return;
        };
        let wire = format!(
            "POST /v1/seal/notice HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: {bearer}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{NOTICE_BODY}",
            NOTICE_BODY.len()
        );
        let _ = stream.write_all(wire.as_bytes());
        let mut sink = Vec::new();
        let _ = stream.read_to_end(&mut sink);
    });
    let waiting = Instant::now();
    while tsa.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            waiting.elapsed() < Duration::from_secs(120),
            "the seal never reached the authority"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let signalled = Instant::now();
    Command::new("kill")
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["-TERM", &server.child.id().to_string()])
        .output()
        .expect("send SIGTERM");
    let status = loop {
        if let Some(status) = server.child.try_wait().expect("server status") {
            break status;
        }
        assert!(
            signalled.elapsed() < Duration::from_secs(15),
            "serve did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0), "graceful exit");
    let warnings: Vec<String> = server
        .log()
        .into_iter()
        .filter(|line| line["level"] == "WARN")
        .filter_map(|line| line["fields"]["message"].as_str().map(str::to_owned))
        .collect();
    assert!(
        warnings
            .iter()
            .any(|message| message
                .starts_with("shutdown grace elapsed with renders or seals in flight")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|message| message
                .starts_with("shutdown window elapsed with connections still open")),
        "{warnings:?}"
    );
}

#[test]
fn a_seal_writes_a_paired_value_free_audit() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);
    let body = seal_json(&fixture, &server);
    drop(server);
    let audit = fixture.audit();
    assert_eq!(audit.len(), 2, "{audit:?}");
    let (request_entry, response_entry) = (&audit[0], &audit[1]);
    assert_eq!(request_entry["phase"], "request");
    assert_eq!(response_entry["phase"], "response");
    assert_eq!(request_entry["correlation"], response_entry["correlation"]);
    assert_eq!(request_entry["record"]["sealId"], "ministry");
    assert!(request_entry["record"].get("outcome").is_none());
    for field in [
        "signedFileDigest",
        "certificateDigest",
        "timestampTokenDigest",
        "documentDigest",
    ] {
        assert!(
            request_entry["record"].get(field).is_none(),
            "{field} is a response value: {request_entry}"
        );
    }
    let record = &response_entry["record"];
    assert_eq!(record["outcome"], "sealed");
    assert_eq!(record["sealId"], "ministry");
    assert_eq!(record["documentDigest"], body["documentDigest"]);
    assert_eq!(record["signedFileDigest"], body["signedFileDigest"]);
    assert_eq!(
        record["certificateDigest"],
        body["seal"]["certificateDigest"]
    );
    assert_eq!(record["dataDigest"], body["dataDigest"]);
    let token_digest = record["timestampTokenDigest"].as_str().unwrap();
    assert!(
        token_digest
            .strip_prefix("sha256:")
            .is_some_and(|hex| hex.len() == 64),
        "{record}"
    );
    for absent in [
        "pdfDigest",
        "pdfSha256",
        "dataSha256",
        "documentSha256",
        "signedFileSha256",
        "certificateSha256",
        "timestampTokenSha256",
    ] {
        assert!(record.get(absent).is_none(), "{absent}: {record}");
    }
    let text = std::fs::read_to_string(fixture.home.join("audit/render.jsonl")).unwrap();
    for protected in [
        TEST_SEAL_ORGANIZATION,
        "Registry Stack Test Seal",
        SEAL_CLIENT,
        "canary-principal",
        "issuer.example.test",
        token.as_str(),
    ] {
        assert!(!text.contains(protected), "audit holds no {protected}");
    }
}

/// What a running seal says about its trust: the JSON `seal` member, the
/// PDF header, the `/ready` entry, every audit entry of the call and the
/// startup warnings naming the seal.
struct TrustSignals {
    json: serde_json::Value,
    header: Option<String>,
    ready: serde_json::Value,
    audit: Vec<serde_json::Value>,
    startup_warnings: usize,
    posture: Option<String>,
    signed_reason: bool,
}

fn trust_signals(fixture: &Fixture) -> TrustSignals {
    let server = start_server(fixture);
    let token = fixture.token("document-generation:seal", SEAL_CLIENT);
    let json = seal_json(fixture, &server)["seal"].clone();
    let reply = post(&server, "/v1/seal/notice", &token, "application/pdf");
    assert_eq!(reply.status, 200);
    let header = reply.header("x-registry-seal-test-only").map(str::to_owned);
    let posture = reply.header("registry-posture").map(str::to_owned);
    let reason = b"/Reason (Registry Stack test seal: not an official document)";
    let signature = read_signed_file(&reply.body, 0);
    let signed_reason = signature.signed_parts[0]
        .windows(reason.len())
        .any(|bytes| bytes == reason);
    let ready =
        request(server.port, "GET", "/ready", &[], None).json()["signing"]["ministry"].clone();
    let startup_warnings = server
        .log()
        .iter()
        .filter(|line| {
            line["level"] == "WARN"
                && line["fields"]["error_code"] == "document-generation.posture.local-assurance"
                && line["fields"]["pointer"] == "/assuranceProfile"
        })
        .count();
    drop(server);
    let audit = fixture.audit();
    TrustSignals {
        json,
        header,
        ready,
        audit,
        startup_warnings,
        posture,
        signed_reason,
    }
}

#[test]
fn a_test_only_seal_says_so_in_every_answer_and_a_production_seal_adds_nothing() {
    let fixture = sealed(None);
    let test_only = trust_signals(&fixture);
    assert_eq!(test_only.json["testOnly"], true, "{}", test_only.json);
    assert_eq!(test_only.header.as_deref(), Some("true"));
    assert_eq!(
        test_only.ready,
        serde_json::json!({"status": "ready", "testOnly": true})
    );
    assert_eq!(test_only.audit.len(), 4, "two calls, paired");
    for record in &test_only.audit {
        assert_eq!(record["record"]["testOnly"], true, "{record}");
        assert_eq!(record["posture"], "development");
    }
    assert_eq!(test_only.startup_warnings, 1);
    assert_eq!(test_only.posture.as_deref(), Some("development"));
    assert!(test_only.signed_reason);

    let production = trust_signals(&transit_sealed());
    assert!(
        production.json.get("testOnly").is_none(),
        "{}",
        production.json
    );
    assert_eq!(production.header, None);
    assert_eq!(production.ready, serde_json::json!({"status": "ready"}));
    assert_eq!(production.audit.len(), 4);
    for record in &production.audit {
        assert!(record["record"].get("testOnly").is_none(), "{record}");
        assert_eq!(record["posture"], "production");
    }
    assert_eq!(production.startup_warnings, 0);
    assert_eq!(production.posture, None);
    assert!(!production.signed_reason);
}

// ----- The documented test seal -----

/// The operate page. Its test-seal steps are run as written by
/// [`the_documented_test_seal_seals_with_a_keygen_key_and_a_test_root_leaf`].
const OPERATE_PAGE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/site/src/content/docs/operate/registry-document-generation.mdx"
);
const TEST_SEAL_HEADING: &str = "### Make a test seal in ten minutes";

/// The body of the one `language` code block in the page section under
/// `heading`.
fn documented_block(page: &str, heading: &str, language: &str) -> String {
    let (_, section) = page
        .split_once(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("the operate page has no `{heading}` section"));
    let end = ["\n## ", "\n### "]
        .iter()
        .filter_map(|next| section.find(next))
        .min()
        .unwrap_or(section.len());
    let fence = format!("\n```{language}\n");
    let mut blocks = section[..end].split(fence.as_str()).skip(1);
    let block = blocks
        .next()
        .unwrap_or_else(|| panic!("`{heading}` holds no {language} block"));
    assert!(
        blocks.next().is_none(),
        "`{heading}` holds more than one {language} block"
    );
    let (body, _) = block
        .split_once("\n```\n")
        .unwrap_or_else(|| panic!("the {language} block under `{heading}` is not closed"));
    format!("{body}\n")
}

/// A directory holding a `registry-document-generation` that runs this build's binary.
/// macOS removes `DYLD_*` variables when `/bin/sh` starts, and a test build
/// finds its libraries through the one cargo sets, so the script sets each
/// again before it runs the binary. Elsewhere it only runs the binary.
fn registry_document_generation_on_path(home: &Path) -> PathBuf {
    let quoted = |value: &str| format!("'{}'", value.replace('\'', r"'\''"));
    let mut script = String::from("#!/bin/sh\n");
    for (name, value) in std::env::vars().filter(|(name, _)| name.starts_with("DYLD_")) {
        script.push_str(&format!("{name}={}\nexport {name}\n", quoted(&value)));
    }
    script.push_str(&format!(
        "exec {} \"$@\"\n",
        quoted(env!("CARGO_BIN_EXE_registry-document-generation"))
    ));
    let bin = home.join("bin");
    std::fs::create_dir(&bin).unwrap();
    write_executable(&bin.join("registry-document-generation"), &script);
    bin
}

/// Write an executable script through a child process. A concurrent test's
/// fork then never inherits a descriptor that is open for writing on it, which
/// would refuse its start with "Text file busy".
fn write_executable(path: &Path, script: &str) {
    use std::io::Write as _;
    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

#[test]
fn the_documented_test_seal_seals_with_a_keygen_key_and_a_test_root_leaf() {
    let page = std::fs::read_to_string(OPERATE_PAGE).expect("the operate page");
    let commands = documented_block(&page, TEST_SEAL_HEADING, "sh");
    let seal = documented_block(&page, TEST_SEAL_HEADING, "yaml");
    let fixture = deployment(None);
    let binary = Path::new(env!("CARGO_BIN_EXE_registry-document-generation"));

    // The page's commands, in an empty directory, with this build's
    // `registry-document-generation` first on the PATH.
    let steps = fixture.home.join("test-seal");
    std::fs::create_dir(&steps).unwrap();
    let path = std::env::join_paths(
        std::iter::once(registry_document_generation_on_path(&fixture.home)).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ),
    )
    .unwrap();
    let ran = Command::new("sh")
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["-eu", "-c", &commands])
        .current_dir(&steps)
        .env("PATH", path)
        .output()
        .expect("run the documented commands");
    assert!(
        ran.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );

    // The page's runtime: the file provider rooted at `secrets`, which then
    // also holds the deployment's JWKS, and the page's seal binding with the
    // chain's absolute path.
    let secrets = steps.join("secrets");
    write_secret(
        &secrets.join("jwks.json"),
        &std::fs::read_to_string(fixture.home.join("jwks.json")).unwrap(),
    );
    let text = std::fs::read_to_string(&fixture.runtime_path).unwrap();
    let rooted = text.replacen(
        &format!("    root: {}\n", fixture.home.display()),
        &format!("    root: {}\n", secrets.display()),
        1,
    );
    assert_ne!(rooted, text);
    let placeholder = "/absolute/path/to/chain.pem";
    assert!(seal.contains(placeholder), "{seal}");
    let chain = steps.join("chain.pem").display().to_string();
    std::fs::write(
        &fixture.runtime_path,
        rooted + &seal.replace(placeholder, &chain),
    )
    .unwrap();

    let checked = Command::new(binary)
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--bundle"])
        .arg(fixture.home.join("package"))
        .arg("--runtime-config")
        .arg(&fixture.runtime_path)
        .args([
            "--environment",
            "--format",
            "json",
            "--posture",
            fixture_posture(&fixture),
        ])
        .output()
        .unwrap();
    let report: serde_json::Value =
        serde_json::from_slice(&checked.stdout).unwrap_or_else(|error| {
            panic!(
                "{error}: {}{}",
                String::from_utf8_lossy(&checked.stdout),
                String::from_utf8_lossy(&checked.stderr)
            )
        });
    assert_eq!(checked.status.code(), Some(0), "{report}");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(
        diagnostics[0]["code"],
        "document-generation.posture.local-assurance"
    );
    assert_eq!(diagnostics[0]["severity"], "warning");

    let server = start_server(&fixture);
    let body = seal_json(&fixture, &server);
    assert_eq!(body["seal"]["level"], "B-B");
    assert_eq!(body["seal"]["testOnly"], true, "{body}");
    let issued = std::fs::read_to_string(steps.join("seal.pem")).unwrap();
    let leaf = base64_decode(
        &issued
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>(),
    );
    assert_eq!(body["seal"]["certificateDigest"], sha256_digest(&leaf));
    let pdf = base64_decode(body["pdfBase64"].as_str().unwrap());
    let signed = read_signed_file(&pdf, first_revision(&fixture).pdf.len());
    let parts = [
        signed.signed_parts[0].as_slice(),
        signed.signed_parts[1].as_slice(),
    ];
    let verified = verify_detached_signature(&signed.cms_der, &parts).expect("the CMS verifies");
    assert_eq!(
        format!("sha256:{}", verified.signer_fingerprint),
        sha256_digest(&leaf)
    );
}

#[test]
fn a_chain_too_large_for_the_reserved_space_refuses_startup() {
    let pki = seal_pki();
    let seal = pki
        .issue_seal_with(SigningAlgorithm::Es256, |params| {
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 55555, 1],
                    vec![0x5a; 256 * 1024],
                ));
        })
        .unwrap();
    let fixture = deployment(Some(SealSpec {
        tsa_url: None,
        seal,
        key_of: None,
    }));
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.runtime.seal-chain-too-large"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/signing/seals/ministry/certificateChainFile"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&seal_member_position(&fixture, "certificateChainFile:")),
        "{stderr}"
    );
}

#[test]
fn a_pdf_a_2_document_seals_within_its_string_limit() {
    let tsa = start_tsa(TsaMode::Grant);
    let fixture = sealed(Some(&tsa));
    let server = start_server(&fixture);
    let reply = post(
        &server,
        "/v1/seal/archive",
        &fixture.token("document-generation:seal", SEAL_CLIENT),
        "application/json",
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let body = reply.json();
    assert_eq!(body["seal"]["level"], "B-T");
    let pdf = base64_decode(body["pdfBase64"].as_str().unwrap());
    let expected = first_revision_of(&fixture, "archive");
    assert!(
        pdf.starts_with(&expected.pdf),
        "the sealed file starts with the exact first revision"
    );
    let signed = read_signed_file(&pdf, expected.pdf.len());
    assert!(
        signed.reserved <= 32_767,
        "a typical B-T seal fits a PDF/A-2 string: {} bytes",
        signed.reserved
    );
    let parts = [
        signed.signed_parts[0].as_slice(),
        signed.signed_parts[1].as_slice(),
    ];
    let verified = verify_detached_signature(&signed.cms_der, &parts).expect("the CMS verifies");
    assert!(
        verified.timestamp_gen_time.is_some(),
        "B-T carries a timestamp"
    );
}

#[test]
fn a_seal_too_large_for_a_document_pdf_standard_refuses_startup() {
    // A B-T seal whose chain makes it reserve about 37 KB: within what a
    // field may reserve, beyond what the PDF/A-2b `archive` can hold.
    let pki = seal_pki();
    let seal = pki
        .issue_seal_with(SigningAlgorithm::Es256, |params| {
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 55555, 1],
                    vec![0x5a; 16 * 1024],
                ));
        })
        .unwrap();
    let fixture = deployment(Some(SealSpec {
        tsa_url: Some("http://127.0.0.1:9/tsr".to_owned()),
        seal,
        key_of: None,
    }));
    let (code, stderr) = refused_startup(&fixture);
    assert_eq!(
        code,
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "{stderr}"
    );
    assert!(
        stderr.contains("document-generation.bundle.seal-space-exceeds-standard"),
        "{stderr}"
    );
    assert!(stderr.contains("/documentTypes/2/seal"), "{stderr}");
    let manifest = fixture.home.join("package/document-generation.yaml");
    assert!(
        stderr.contains(&position_in(&manifest, "- id: archive", "seal:")),
        "{stderr}"
    );
    assert!(
        stderr.contains("PDF/A-2 and PDF/A-3 limit a string to 32767 bytes"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("/documentTypes/0/seal"),
        "the plain notice keeps its seal: {stderr}"
    );
}

/// Write sealed files served by the seal route for an external validator
/// such as `products/document-generation/scripts/validate-seal.py`: a B-T and a B-B
/// notice, B-T PDF/A-1b, PDF/A-2b and PDF/A-4 archives and a B-T PDF/UA-1
/// notice, each with its `documentDigest`, and the seal and timestamp trust
/// roots. Run it with `REGISTRY_SEAL_SAMPLE_DIR` naming an existing
/// directory.
#[test]
#[ignore = "writes served seal samples to REGISTRY_SEAL_SAMPLE_DIR"]
fn write_served_seal_samples() {
    let dir = PathBuf::from(
        std::env::var_os("REGISTRY_SEAL_SAMPLE_DIR").expect("REGISTRY_SEAL_SAMPLE_DIR is set"),
    );
    let tsa = start_tsa(TsaMode::Grant);
    let pki = seal_pki();
    std::fs::write(dir.join("seal-root.pem"), pki.root_certificate_pem()).unwrap();
    std::fs::write(dir.join("tsa-root.pem"), &tsa.root_pem).unwrap();
    let timestamped = sealed_by(&pki, Some(&tsa));
    let untimestamped = sealed_by(&pki, None);
    for (name, fixture, document) in [
        ("notice-b-t", &timestamped, "notice"),
        ("archive-b-t", &timestamped, "archive"),
        ("archive-1b-b-t", &timestamped, "archive-1b"),
        ("archive-4-b-t", &timestamped, "archive-4"),
        ("archive-1a-b-t", &timestamped, "archive-1a"),
        ("archive-2a-b-t", &timestamped, "archive-2a"),
        ("archive-2u-b-t", &timestamped, "archive-2u"),
        ("archive-3a-b-t", &timestamped, "archive-3a"),
        ("archive-3b-b-t", &timestamped, "archive-3b"),
        ("archive-3u-b-t", &timestamped, "archive-3u"),
        ("archive-4e-b-t", &timestamped, "archive-4e"),
        ("archive-4f-b-t", &timestamped, "archive-4f"),
        ("accessible-b-t", &timestamped, "accessible"),
        ("notice-b-b", &untimestamped, "notice"),
    ] {
        let server = start_server(fixture);
        let reply = post(
            &server,
            &format!("/v1/seal/{document}"),
            &fixture.token("document-generation:seal", SEAL_CLIENT),
            "application/json",
        );
        assert_eq!(
            reply.status,
            200,
            "{name}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        let body = reply.json();
        let pdf = base64_decode(body["pdfBase64"].as_str().expect("pdfBase64"));
        std::fs::write(dir.join(format!("{name}.pdf")), &pdf).unwrap();
        std::fs::write(
            dir.join(format!("{name}.document-digest")),
            body["documentDigest"].as_str().expect("documentDigest"),
        )
        .unwrap();
    }
}
