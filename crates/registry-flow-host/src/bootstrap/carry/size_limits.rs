// SPDX-License-Identifier: Apache-2.0
//! The operator lowers a size limit while a write is under way. The limit may
//! delay the run, but it never decides what the partner did.
use super::{
    connections::{
        altered, carried, edited, hours, hours_rules, item, plain, search, search_rules,
    },
    direct_http::{
        application, booking, booking_rules, live_booking, private_listener, receive, request,
        respond, tls, Installation,
    },
    *,
};
use crate::clock::tests::logged;
use std::sync::Mutex;
use tokio::net::TcpListener;

/// Every stage is a process of its own. Nothing of an earlier host remains.
pub(super) fn stage<T>(work: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let done = runtime.block_on(async { timeout(Duration::from_secs(60), work).await });
    runtime.shutdown_timeout(Duration::from_secs(5));
    done.expect("the stage did not finish")
}

pub(super) type Paths = (PathBuf, PathBuf);

pub(super) async fn command(
    paths: &Paths,
    prior: &[Paths],
    command: fn(Vec<PathBuf>) -> Operation,
) -> Value {
    let (runtimes, installations): (Vec<_>, Vec<_>) = prior.iter().cloned().unzip();
    let cli = Cli {
        posture: Some("development".into()),
        runtime: paths.0.clone(),
        command: command(runtimes),
    };
    run_with_prior(cli, &paths.1, &installations).await.unwrap()
}

pub(super) async fn activate(paths: &Paths, prior: &[Paths]) {
    let plan = command(paths, prior, |prior| Operation::Plan { prior }).await;
    let (runtimes, installations): (Vec<_>, Vec<_>) = prior.iter().cloned().unzip();
    let cli = Cli {
        posture: Some("development".into()),
        runtime: paths.0.clone(),
        command: apply(&plan, &runtimes),
    };
    run_with_prior(cli, &paths.1, &installations).await.unwrap();
}

/// The methods that reached the partner, in their order.
struct Partner {
    listener: std::net::TcpListener,
    secure: bool,
    seen: Mutex<Vec<String>>,
}

impl Partner {
    fn new(listener: TcpListener, secure: bool) -> Self {
        Self {
            listener: listener.into_std().unwrap(),
            secure,
            seen: Mutex::default(),
        }
    }

    fn count(&self, method: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter().filter(|m| *m == method).count()
    }

    async fn serve(&self, reply: impl AsyncFn(&str) -> (u16, Value)) {
        let listener = TcpListener::from_std(self.listener.try_clone().unwrap()).unwrap();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            if self.secure {
                self.answer(tls().accept(socket).await.unwrap(), &reply)
                    .await;
            } else {
                self.answer(socket, &reply).await;
            }
        }
    }

    async fn answer<S>(&self, mut socket: S, reply: &impl AsyncFn(&str) -> (u16, Value))
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let head = receive(&mut socket).await;
        let method = head.split(' ').next().unwrap().to_owned();
        self.seen.lock().unwrap().push(method);
        let (status, body) = reply(&head).await;
        respond(socket, status, &body.to_string()).await;
    }
}

/// Serve one deployment next to the partner until `work` is done.
async fn serving<T>(
    paths: &Paths,
    prior: &[Paths],
    partner: &Partner,
    reply: impl AsyncFn(&str) -> (u16, Value),
    work: impl Future<Output = T>,
) -> T {
    tokio::select! {
        ended = command(paths, prior, |prior| Operation::Serve { prior }) => panic!("{ended}"),
        () = partner.serve(reply) => unreachable!("the partner serves until the stage ends"),
        done = work => done,
    }
}

/// Activate the first deployment of a fresh ledger and admit one run.
pub(super) async fn begin(paths: &Paths, process: &str, input: Value) -> uuid::Uuid {
    command(paths, &[], |_none| Operation::Migrate).await;
    activate(paths, &[]).await;
    let api = desk(paths, &[]).await;
    let operator = operator();
    let started = api.flow.admit(&operator, process, "one", input, None);
    started.await.unwrap().run
}

fn operator() -> Principal {
    Principal {
        subject: "operator".into(),
        role: "counter-intake".into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadAll,
            Permission::Reconcile,
            Permission::Cancel,
        ],
    }
}

/// The operator's commands while no host serves. One process at a time writes
/// the journal of a runtime file.
pub(super) async fn desk(paths: &Paths, prior: &[Paths]) -> Arc<Api> {
    let runtime = load(&paths.0, &paths.1).unwrap();
    let database = runtime.database(false).await.unwrap();
    let prior = prior
        .iter()
        .map(|paths| load(&paths.0, &paths.1).unwrap().plan as Arc<dyn Plan>)
        .collect();
    runtime.api(database, prior).await.unwrap()
}

async fn order(
    paths: &Paths,
    prior: &[Paths],
    run: uuid::Uuid,
    action: Action,
) -> registry_flow::Result<()> {
    let api = desk(paths, prior).await;
    let status = api.flow.status(&operator(), run).await.unwrap();
    let command = Command {
        action,
        command_id: uuid::Uuid::new_v4(),
        expected_revision: status.revision,
        reason_code: "incident".into(),
        even_if_changed: false,
        send_again: false,
        report: None,
    };
    let result = api.flow.command(&operator(), run, &command).await;
    if matches!(result, Err(registry_flow::Error::NothingToAsk(_))) {
        let after = api.flow.status(&operator(), run).await.unwrap();
        assert_eq!(after.revision, status.revision);
    }
    result.map(|_| ())
}

/// Wait in the ledger until the run has this state and reason.
pub(super) async fn until(paths: &Paths, run: uuid::Uuid, state: &str, reason: Option<&str>) {
    let runtime = load(&paths.0, &paths.1).unwrap();
    let database = runtime.database(false).await.unwrap();
    let session = database.protected_session().await.unwrap();
    let select = "SELECT state, reason FROM flow_runs WHERE run_id=$1";
    let started = std::time::Instant::now();
    loop {
        let row = session.query_one(select, &[&run]).await.unwrap();
        let seen: (String, Option<String>) = (row.get(0), row.get(1));
        if seen.0 == state && (reason.is_none() || seen.1.as_deref() == reason) {
            return;
        }
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(45), "{seen:?}, not {reason:?}");
        sleep(Duration::from_millis(100)).await;
    }
}

/// A write without a key. Only a person can settle its outcome.
fn parcel(approved_request_bytes: u32) -> Installation {
    let project = altered(
        "../../products/flow/integration/http_requests/submit",
        "maximumRequestBytes: 1024",
        &format!("maximumRequestBytes: {approved_request_bytes}"),
    );
    let office = Installation::new(project, "http-worker", "http");
    office.write(
        "service.yaml",
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  flow-operator: {actorKind: service, accessProfiles: {flow: [inspect]}}
  http-worker: {actorKind: service, accessProfiles: {http: [direct]}}
",
    );
    office
}

fn parcel_rules() -> Value {
    json!({"audience":"depot","operations":{"request":{"role":"http-worker","profile":"direct",
        "reconciliationRole":"flow-operator","attemptTimeoutMilliseconds":2000,
        "variants":[{"settings":{"request":"submit","version":"1"},"directHttp":{
            "enabled":true,"authentication":"none","destination":"unrestricted",
            "network":"private","transport":"private-network-plaintext",
            "allowedPrivateCidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],
            "effect":"write","recipient":"depot","purpose":"dispatch","methods":["SUBMIT"],
            "connectTimeoutMilliseconds":500,"attemptTimeoutMilliseconds":2000,
            "maximumRequestBytes":1024,"maximumResponseBytes":256,"maximumRequestsPerMinute":60}}]}}})
}

/// The booking that the partner made for the first request.
async fn booked(head: &str) -> (u16, Value) {
    let path = head.split(' ').nth(1).unwrap();
    let key = path.rsplit('/').next().unwrap();
    let note = "x".repeat(256);
    (200, json!({"requestKey":key,"id":"visit-1","note":note}))
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL, FLOW_TEST_EXTERNAL_IP and disposable TLS fixture"]
fn a_sent_write_goes_on_once_a_lowered_size_limit_is_raised_again() {
    let (office, rules, partner) = stage(async {
        let (office, rules, listener) = live_booking().await;
        (office, rules, Partner::new(listener, true))
    });
    let deployment = |name: &str, fields: &[(&str, Value)]| {
        let file = format!("{name}.yaml");
        drop(office.load(&file, edited(rules.clone(), fields)).unwrap());
        (office.runtime(name), office.path(&file))
    };
    let first = deployment("first", &[]);
    let prior = std::slice::from_ref(&first);
    let run = stage(begin(&first, "booking", application()));
    // Stop with the first lookup in flight. Once the reply is recorded,
    // a reconciliation can bring the next automatic lookup forward.
    let lookup = tokio::sync::Notify::new();
    let busy = async |head: &str| {
        if head.starts_with("GET ") {
            lookup.notify_one();
            std::future::pending::<()>().await;
        }
        (503, json!({}))
    };
    stage(serving(&first, &[], &partner, busy, lookup.notified()));
    assert_eq!(*partner.seen.lock().unwrap(), ["POST", "GET"]);

    for (name, limit) in [
        ("answer", "maximumResponseBytes"),
        ("request", "maximumRequestBytes"),
    ] {
        let lowered = deployment(name, &[(limit, json!(64))]);
        stage(activate(&lowered, prior));
        let asked = partner.count("GET");
        stage(order(&lowered, prior, run, Action::Reconcile)).unwrap();
        let held = until(&lowered, run, "blocked", Some("owner-unavailable"));
        stage(serving(&lowered, prior, &partner, booked, held));
        // An answer over the limit came from the partner. A lookup over the
        // limit has not left this host.
        assert_eq!(partner.count("GET") > asked, name == "answer", "{name}");
    }

    let raised = deployment("raised", &[("maximumResponseBytes", json!(4096))]);
    stage(activate(&raised, prior));
    stage(order(&raised, prior, run, Action::Reconcile)).unwrap();
    let completed = until(&raised, run, "completed", None);
    stage(serving(&raised, prior, &partner, booked, completed));
    assert_eq!(partner.count("POST"), 1);
}

/// One office that sends parcel details to a partner on this machine.
fn dispatch(approved_request_bytes: u32) -> (Installation, Paths, Partner, uuid::Uuid) {
    let listener = stage(private_listener());
    let target = format!("http://{}/parcels", listener.local_addr().unwrap());
    let office = parcel(approved_request_bytes);
    drop(office.load("installation.yaml", parcel_rules()).unwrap());
    let paths = (office.runtime("first"), office.path("installation.yaml"));
    let input = json!({"target":target,"verb":"SUBMIT","item":"box","count":1,
        "privateTag":"local-only"});
    let run = stage(begin(&paths, "submit", input));
    (office, paths, Partner::new(listener, false), run)
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL and FLOW_TEST_EXTERNAL_IP"]
fn a_manual_write_with_an_answer_over_the_limit_waits_for_a_person() {
    let (_office, paths, partner, run) = dispatch(1024);
    let done = async |_head: &str| (200, json!({"note":"queued","extra":"x".repeat(512)}));
    let held = || until(&paths, run, "blocked", Some("unknown"));
    stage(serving(&paths, &[], &partner, done, held()));
    // There is no key to ask about. Only a person can settle this write.
    assert_eq!(
        stage(order(&paths, &[], run, Action::Reconcile)),
        Err(registry_flow::Error::NothingToAsk(vec![
            registry_flow::NotAsked {
                reason: "unknown".into(),
                steps: vec!["send".into()],
            }
        ]))
    );
    stage(serving(&paths, &[], &partner, done, async {
        sleep(Duration::from_secs(3)).await;
        held().await;
    }));
    assert_eq!(*partner.seen.lock().unwrap(), ["SUBMIT"]);
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL and FLOW_TEST_EXTERNAL_IP"]
fn a_request_over_the_approved_limit_is_never_handed_over_and_can_be_cancelled() {
    let (_office, paths, partner, run) = dispatch(64);
    let done = async |_head: &str| (200, json!({"note":"queued"}));
    let refused = until(&paths, run, "blocked", Some("binding-invalid"));
    stage(serving(&paths, &[], &partner, done, refused));
    let effect = stage(async {
        let runtime = load(&paths.0, &paths.1).unwrap();
        let database = runtime.database(false).await.unwrap();
        let session = database.protected_session().await.unwrap();
        let select = "SELECT first_handed_at IS NULL, attempts FROM flow_effects WHERE run_id=$1";
        let row = session.query_one(select, &[&run]).await.unwrap();
        (row.get::<_, bool>(0), row.get::<_, i16>(1))
    });
    assert_eq!(effect, (true, 0));
    stage(order(&paths, &[], run, Action::Cancel)).unwrap();
    let cancelled = until(&paths, run, "cancelled", None);
    stage(serving(&paths, &[], &partner, done, cancelled));
    assert!(partner.seen.lock().unwrap().is_empty());
}

/// The address belongs to no peer, so a request that left would not return
/// before the time limit.
#[test]
fn a_request_over_the_active_limit_stays_here_and_the_log_names_the_limit() {
    let office = booking();
    office.write("token", "synthetic");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let old = booking_rules("https://10.20.30.5");
    let small = edited(old.clone(), &[("maximumRequestBytes", json!(64))]);
    let (host, earlier) = carried(&office, old, small).unwrap();
    let request = runtime.block_on(request(&host, &earlier, application()));
    let observe = |mode| logged(|| runtime.block_on(host.observe(&request, mode, None)));
    let (sent, log) = observe(Mode::Dispatch);
    assert!(matches!(sent, Observation::NotDispatched), "{log}");
    let mut again = request.clone();
    again.protected["dispatchAttempt"] = json!(2);
    let sent = runtime.block_on(host.observe(&again, Mode::Dispatch, None));
    assert!(matches!(sent, Observation::NotDispatched));
    for part in ["inspection.book", "maximumRequestBytes", "bytes=64"] {
        assert!(log.contains(part), "{log}");
    }
    assert!(!log.contains("10.20.30.5") && !log.contains("case-1"));
    // The question is too large as well, but the write may have arrived.
    for mode in [Mode::Lookup, Mode::Close] {
        let (asked, log) = observe(mode);
        assert!(matches!(asked, Observation::Unknown), "{log}");
    }
}

/// A new plan cannot run under a limit below its own. The operator reads which
/// one, because nothing is served until it is corrected.
#[tokio::test]
async fn a_limit_below_the_approved_package_is_named_when_the_activation_is_refused() {
    let office = search("http://10.20.30.5");
    for (field, asked) in [("maximumRequestBytes", 1024), ("maximumResponseBytes", 256)] {
        let rules = edited(search_rules(), &[(field, json!(64))]);
        drop(office.load("installation.yaml", rules).unwrap());
        let cli = Cli {
            posture: Some("development".into()),
            runtime: office.runtime("first"),
            command: Operation::Plan { prior: Vec::new() },
        };
        let mut diagnostic = None;
        let installation = office.path("installation.yaml");
        let refused = run_with_prior_diagnostic(cli, &installation, &[], &mut diagnostic).await;
        assert_eq!(refused.err(), Some(Error::Incompatible));
        let problem = diagnostic.expect(field);
        assert_eq!(
            problem.path,
            format!("/providers/web/operations/request/variants/0/directHttp/{field}")
        );
        let expected =
            format!("web.request asks for {field} {asked}, but this installation allows 64.");
        assert_eq!(problem.message, expected);
    }
}

/// Asking again may help once the operator raises the limit of the
/// installation. It cannot help against the limit of the approved package.
#[test]
#[ignore = "requires a disposable private listener"]
fn a_read_answer_over_the_limit_is_unclear_unless_the_package_set_the_limit() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime.block_on(private_listener());
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    // The approved package allows 256 bytes for the search and names no size
    // for the opening hours. A new request over the limit of the installation
    // is refused at its activation, so an earlier one asks here.
    let hours_within = |bytes| hours_rules(&endpoint, bytes, 3000);
    let small = edited(search_rules(), &[("maximumResponseBytes", json!(64))]);
    let cases = [
        (hours(), hours_within(4096), hours_within(64), 64, true),
        (search(&endpoint), search_rules(), small, 64, true),
        (
            search(&endpoint),
            search_rules(),
            search_rules(),
            256,
            false,
        ),
    ];
    for (office, old, active, limit, raisable) in cases {
        let (host, earlier) = carried(&office, old, active).unwrap();
        let direct = !earlier
            .plan
            .package()
            .bindings
            .contains_key("directory.hours");
        let (operation, input) = if direct {
            ("web.request", item())
        } else {
            let input = json!({"district":"north","period":"am"});
            ("directory.hours", input)
        };
        let request = runtime.block_on(request(&host, &earlier, input));
        let body = json!({"note":"synthetic-content","extra":"x".repeat(512)}).to_string();
        let ((observed, _), log) = logged(|| {
            runtime.block_on(async {
                tokio::join!(
                    host.observe(&request, Mode::Dispatch, None),
                    plain(&listener, 0, &body)
                )
            })
        });
        if raisable {
            assert!(
                matches!(observed, Observation::Unknown),
                "{operation}: {log}"
            );
        } else {
            assert!(
                matches!(observed, Observation::Invalid),
                "{operation}: {log}"
            );
        }
        let value = format!("bytes={limit}");
        for part in ["WARN", operation, "maximumResponseBytes", &value] {
            assert!(log.contains(part), "{operation}: {log}");
        }
        assert!(!log.contains("synthetic-content") && !log.contains(&endpoint));
    }
}
