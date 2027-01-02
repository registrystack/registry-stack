// SPDX-License-Identifier: Apache-2.0
//! Installed direct HTTP requests. A live peer listens only on a disposable
//! private interface with a certificate issued for it.
use super::*;
use crate::clock::tests::{logged, NAMES_THE_CLOCK};
use chrono::{DateTime, TimeDelta, Utc};
use registry_flow_core::Stimulus;
use std::net::IpAddr;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    rustls::{
        crypto::CryptoProvider,
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

/// One package with one provider and the runtime file for it.
pub(super) struct Installation {
    _dir: tempfile::TempDir,
    root: PathBuf,
    project: registry_flow_core::Project,
    runtime: PathBuf,
}

impl Installation {
    pub(super) fn new(project: registry_flow_core::Project, worker: &str, access: &str) -> Self {
        let dir = fixture();
        let root = dir.path().canonicalize().unwrap();
        let package = root.join("package");
        let digest = project.build(&package).unwrap();
        fs::write(
            root.join("service.yaml"),
            format!(
                "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {{actorKind: service, accessProfiles: {{flow: [intake]}}}}
  {worker}: {{actorKind: service, accessProfiles: {{{access}: [direct]}}}}
"
            ),
        )
        .unwrap();
        let contract = project.plan.contracts.values().next().unwrap();
        fs::write(
            root.join("contract.json"),
            &project.sources()[&format!("contracts/providers/{}.json", contract.provider)],
        )
        .unwrap();
        let runtime = machine_runtime(
            &root,
            "1",
            &package,
            &digest,
            json!({"counter-intake":{"role":"counter-intake","scopes":{"intake":"start"}}}),
        );
        Self {
            _dir: dir,
            root,
            project,
            runtime,
        }
    }

    pub(super) fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.root.join(name), bytes).unwrap();
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// The runtime file of a further process. Each has a journal of its own.
    pub(super) fn runtime(&self, name: &str) -> PathBuf {
        let mut config: Value = serde_json::from_slice(&fs::read(&self.runtime).unwrap()).unwrap();
        config["auditFile"] = json!(self.path(&format!("journal-{name}")));
        let path = self.path(&format!("runtime-{name}.yaml"));
        fs::write(&path, config.to_string()).unwrap();
        path
    }

    /// Load, but do not bind, one installation of the package.
    pub(super) fn load(&self, name: &str, mut provider: Value) -> Result<(Site, Runtime)> {
        let (alias, contract) = self.project.plan.contracts.iter().next().unwrap();
        provider["provider"] = json!(contract.provider);
        provider["contractRef"] = json!("secret:file/contract.json");
        provider["expectedDigest"] = json!(self.project.plan.provider_digests[alias]);
        let path = self.root.join(name);
        fs::write(
            &path,
            json!({"apiVersion":ENVELOPE.api_version,"kind":ENVELOPE.kind,
                "secretProviders":{"file":{"root":self.root}},
                "providers":{(alias):provider},"hooks":{}})
            .to_string(),
        )
        .unwrap();
        let site = Site::load(&path, declared(Some("development")).unwrap(), &mut None)?;
        let runtime = Runtime::load(
            &self.runtime,
            Some("development"),
            site.providers(Arc::new(Standalone), &mut None)?,
        )?;
        Ok((site, runtime))
    }
}

pub(super) fn booking() -> Installation {
    let source = "../../products/flow/integration/direct_booking";
    let project =
        registry_flow_core::load(Path::new(env!("CARGO_MANIFEST_DIR")).join(source)).unwrap();
    Installation::new(project, "booking-worker", "partner")
}

/// Without a token file no request can leave this process.
pub(super) fn booking_rules(endpoint: &str) -> Value {
    json!({"endpoint":endpoint,"audience":"partner","operations":{"book":{
        "role":"booking-worker","profile":"direct","tokenRef":"secret:file/token",
        "attemptTimeoutMilliseconds":2000,"variants":[{"settings":{"version":"1"},"directHttp":{
            "enabled":true,"effect":"write","destination":"fixed","path":"/visits",
            "methods":["POST"],"recipient":"district","purpose":"check",
            "verifiedFields":["visit"],"authentication":"bearer","network":"private",
            "transport":"verified-tls",
            "allowedPrivateCidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],
            "connectTimeoutMilliseconds":500,"attemptTimeoutMilliseconds":2000,
            "maximumRequestBytes":8192,"maximumResponseBytes":2048,"maximumRequestsPerMinute":60,
            "protocol":{"lookupPath":"/visits/by-request/{operationKey}",
                "settlementPath":"/visits/by-request/{operationKey}/settle",
                "committedStatus":201,"idPointer":"/id","acceptanceSeconds":15,
                "retired":{"pointer":"/code","equals":"key_retired"},
                "nonCommit":{"pointer":"/code","equals":"slot_taken"}}}}]}}})
}

/// The direct HTTP rules of the only operation.
pub(super) fn direct(provider: &mut Value) -> &mut Value {
    let operations = provider["operations"].as_object_mut().unwrap();
    &mut operations.values_mut().next().unwrap()["variants"][0]["directHttp"]
}

/// The host of one installation without an earlier one.
pub(super) fn installed(office: &Installation, provider: Value) -> (Dispatch, Runtime) {
    let (site, runtime) = office.load("installation.yaml", provider).unwrap();
    let bound = site
        .bind(&runtime, None, Deployment::Current, &mut None)
        .unwrap();
    let revision = runtime.plan.package().binding_revision().unwrap();
    let host = Dispatch {
        checks: Default::default(),
        site,
        by_revision: OnceLock::from(BTreeMap::from([(revision, bound)])),
    };
    (host, runtime)
}

/// The worker's first request of a run admitted with this plan.
pub(super) async fn request(host: &Dispatch, runtime: &Runtime, input: Value) -> Invocation {
    let plan = runtime.plan.checked();
    let package = runtime.plan.package();
    let process = plan.processes.keys().next().unwrap();
    let run = uuid::Uuid::new_v4();
    let state = plan.begin(&run.to_string(), process, &input, 0).unwrap();
    let first = plan.decide(&state, 0, Stimulus::Wake).unwrap();
    let intent = &first.intents[0];
    let (operation, binding) = package.bindings.iter().next().unwrap();
    let occurrence = &intent.occurrence;
    let mut request = Invocation {
        run,
        step: occurrence.key().unwrap(),
        operation: operation.clone(),
        operation_key: occurrence
            .effect(
                &package.institution,
                &package.project,
                operation,
                &binding.destination,
                "business",
            )
            .unwrap(),
        destination: binding.destination.clone(),
        audience: binding.audience.clone(),
        service_role: binding.role.clone(),
        binding_revision: package.binding_revision().unwrap(),
        call: plan.invocation(process, &intent.call).unwrap(),
        protected: json!({"process":process,"procedure":process,"step":occurrence.step,
            "occurrence":occurrence,"roles":intent.roles,"steps":{},"dispatchAttempt":1}),
        deadline_seconds: None,
    };
    if let Some(prepared) = host.prepare(&request).await.unwrap() {
        request.protected["prepared"] = prepared;
    }
    request
}

pub(super) fn application() -> Value {
    json!({"applicationRef":"case-1","privateTag":"local-only"})
}

/// A durable acceptance dated by the partner's clock.
pub(super) fn receipt(request: &Invocation, created: DateTime<Utc>, seconds: i64) -> Value {
    json!({"requestKey":request.operation_key,
        "requestDigest":request.protected["prepared"]["requestDigest"],
        "acceptanceId":"receipt-1","durable":true,"createdAt":created,
        "availableUntil":created+TimeDelta::seconds(seconds)})
}

fn saved(request: &Invocation, created_at: DateTime<Utc>, seconds: i64) -> Acceptance {
    let available_until = created_at + TimeDelta::seconds(seconds);
    Acceptance {
        binding: json!({"key":request.operation_key,
            "requestDigest":request.protected["prepared"]["requestDigest"],
            "acceptanceDigest":cfg::sha256_uri(b"receipt-1"),
            "createdAt":created_at,"availableUntil":available_until}),
        created_at,
        due_at: None,
        available_until,
    }
}

pub(super) async fn private_listener() -> TcpListener {
    let ip: IpAddr = std::env::var("FLOW_TEST_EXTERNAL_IP")
        .expect("select a disposable local private interface")
        .parse()
        .unwrap();
    assert!(registry_platform_httputil::loopback::private_address_eligible(ip));
    TcpListener::bind((ip, 0)).await.unwrap()
}

pub(super) fn certificates(name: &str) -> Vec<u8> {
    let root = std::env::var_os("FLOW_TEST_EXTERNAL_TLS").expect("disposable test CA directory");
    fs::read(Path::new(&root).join(name)).unwrap()
}

pub(super) fn tls() -> TlsAcceptor {
    let _ = registry_platform_httputil::try_reqwest_client_builder().unwrap();
    let certificate = CertificateDer::from_pem_slice(&certificates("server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&certificates("server.key")).unwrap();
    let server =
        ServerConfig::builder_with_provider(CryptoProvider::get_default().unwrap().clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
    TlsAcceptor::from(Arc::new(server))
}

/// A booking peer on this machine, its rules and the installation that calls it.
pub(super) async fn live_booking() -> (Installation, Value, TcpListener) {
    let listener = private_listener().await;
    let office = booking();
    office.write("token", "synthetic");
    office.write("ca.pem", certificates("ca.pem"));
    let mut rules = booking_rules(&format!("https://{}", listener.local_addr().unwrap()));
    direct(&mut rules)["caBundleRef"] = json!("secret:file/ca.pem");
    (office, rules, listener)
}

/// Answer one request after a delay and return its method.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    delay: Duration,
    status: u16,
    body: String,
) -> String {
    let head = receive(&mut socket).await;
    sleep(delay).await;
    respond(socket, status, &body).await;
    head.split(' ').next().unwrap().to_owned()
}

pub(super) async fn receive<S: AsyncRead + Unpin>(socket: &mut S) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32768);
        head.push(socket.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let size = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    socket.read_exact(&mut vec![0; size]).await.unwrap();
    head
}

pub(super) async fn respond<S: AsyncWrite + Unpin>(mut socket: S, status: u16, body: &str) {
    let reply = format!("HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    // A caller past its own time limit has already closed the connection.
    if socket.write_all(reply.as_bytes()).await.is_ok() {
        let _closed = socket.shutdown().await;
    }
}

pub(super) async fn exchange(
    host: &Dispatch,
    listener: &TcpListener,
    request: &Invocation,
    mode: Mode,
    accepted: Option<&Acceptance>,
    reply: (u16, Value),
) -> (Observation, String) {
    let peer = async {
        let (socket, _) = listener.accept().await.unwrap();
        let socket = tls().accept(socket).await.unwrap();
        serve(socket, Duration::ZERO, reply.0, reply.1.to_string()).await
    };
    tokio::join!(host.observe(request, mode, accepted), peer)
}

/// A direct request takes the same proof of its history as any other call.
/// The address answers nobody, so an attempt to send would be unavailable.
#[tokio::test]
async fn a_partner_request_with_other_receipts_than_its_plan_is_denied_unsent() {
    let office = booking();
    office.write("token", "synthetic");
    let (host, installed) = installed(&office, booking_rules("https://10.20.30.5"));
    let request = request(&host, &installed, application()).await;
    host.access(&request).await.unwrap();
    let mut other = request.clone();
    other.protected["roles"]["approval"] = json!([request.step]);
    assert_eq!(host.access(&other).await, Err(Error::Invalid));
    assert_eq!(host.prepare(&other).await, Err(Error::Invalid));
    assert!(!host.permits(&other).await);
    for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
        let observed = host.observe(&other, mode, None).await;
        assert!(matches!(observed, Observation::Denied));
    }
}

/// The saved acceptance is checked before a poll leaves this process.
#[test]
fn a_saved_acceptance_dated_slightly_ahead_stays_valid_until_its_exact_expiry() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let office = booking();
    // Prepare with the original credential, then poll without it.
    office.write("token", "synthetic");
    let (host, installed) = installed(&office, booking_rules("https://10.20.30.5"));
    let request = runtime.block_on(request(&host, &installed, application()));
    fs::remove_file(office.path("token")).unwrap();
    let poll = |ahead: i64, seconds: i64| {
        let created = Utc::now() + TimeDelta::milliseconds(ahead);
        let accepted = saved(&request, created, seconds);
        logged(|| runtime.block_on(host.observe(&request, Mode::Lookup, Some(&accepted))))
    };
    // The absent credential ends a valid poll without a connection.
    for ahead in [-5_000, 0, 250, 30_000, 59_000] {
        let (observed, log) = poll(ahead, 12);
        assert!(matches!(observed, Observation::Unknown), "{ahead}");
        assert!(!log.contains(NAMES_THE_CLOCK), "{ahead}: {log}");
    }
    let (observed, log) = poll(65_000, 12);
    assert!(matches!(observed, Observation::Unknown));
    assert!(log.contains(NAMES_THE_CLOCK), "{log}");
    for (ahead, seconds) in [(-12_000, 12), (-5_000, 5), (30_000, -1), (0, 16)] {
        let (observed, _) = poll(ahead, seconds);
        assert!(matches!(observed, Observation::Invalid), "{ahead}");
    }
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn an_acceptance_from_a_partner_slightly_ahead_is_kept_and_polled() {
    let (office, rules, listener) = live_booking().await;
    let (host, installed) = installed(&office, rules);
    let request = request(&host, &installed, application()).await;
    for ahead in [-2_000, 0, 20, 250, 30_000, 59_000] {
        let reply = receipt(&request, Utc::now() + TimeDelta::milliseconds(ahead), 12);
        let (first, _) = exchange(
            &host,
            &listener,
            &request,
            Mode::Dispatch,
            None,
            (202, reply.clone()),
        )
        .await;
        let Observation::Accepted(accepted) = first else {
            panic!("the acceptance of a partner {ahead} ms ahead was refused")
        };
        let (next, _) = exchange(
            &host,
            &listener,
            &request,
            Mode::Lookup,
            Some(&accepted),
            (202, reply),
        )
        .await;
        assert!(matches!(next, Observation::Pending), "{ahead}");
    }
}

/// The worker looks up an unclear write. It never sends the write again.
#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn an_acceptance_from_a_partner_too_far_ahead_is_unclear_until_a_lookup_confirms_it() {
    let (office, rules, listener) = live_booking().await;
    let (host, installed) = installed(&office, rules);
    let request = request(&host, &installed, application()).await;
    let reply = receipt(&request, Utc::now() + TimeDelta::milliseconds(65_000), 12);
    let mut sent = vec![];
    for (mode, wait) in [
        (Mode::Dispatch, 0),
        (Mode::Lookup, 0),
        (Mode::Lookup, 5_500),
    ] {
        sleep(Duration::from_millis(wait)).await;
        let (observed, method) =
            exchange(&host, &listener, &request, mode, None, (202, reply.clone())).await;
        sent.push(method);
        if wait == 0 {
            assert!(matches!(observed, Observation::Unknown));
        } else {
            assert!(matches!(observed, Observation::Accepted(_)));
        }
    }
    assert_eq!(sent, ["POST", "GET", "GET"]);
}
