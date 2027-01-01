// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{
    bootstrap::{carry, check_prior, Deployment, Dispatch, Runtime, Site},
    caller::{tokens, Caller},
};
use registry_breg_client::BRegProblemCode;
use registry_flow::{Acceptance, Error, Invocation, Mode, Observation, Owner, Plan};
use registry_platform_config::SecretProvider;
use registry_platform_testing::{
    fixtures, CapturedDiagnosticLogs, TestAuthorizationServer, TestClient,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        OnceLock,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const CLIENT: &str = "flow-worker";
const RESOURCE: &str = "urn:example:office";

/// Answers every request on loopback with the same status and body, slowly
/// enough that requests which are not serialised overlap.
pub(in crate::bootstrap) struct Peer {
    pub(in crate::bootstrap) origin: String,
    asked: Arc<AtomicUsize>,
    answer: Arc<Mutex<(u16, Value)>>,
}

impl Peer {
    pub(in crate::bootstrap) async fn start(status: u16, body: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(AtomicUsize::new(0));
        let answer = Arc::new(Mutex::new((status, body)));
        let (count, reply) = (asked.clone(), answer.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (count, reply) = (count.clone(), reply.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !complete(&request) {
                        if stream.read_buf(&mut request).await.unwrap() == 0 {
                            return;
                        }
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let (status, body) = reply.lock().unwrap().clone();
                    let media = if body["code"].is_string() {
                        "application/problem+json"
                    } else {
                        "application/json"
                    };
                    let body = body.to_string();
                    let head = format!(
                        "HTTP/1.1 {status} Answer\r\nContent-Type: {media}\r\nCache-Control: no-store\r\nVary: authorization, accept\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    // The caller may have given up.
                    let _ = stream.write_all((head + &body).as_bytes()).await;
                });
            }
        });
        Self {
            origin,
            asked,
            answer,
        }
    }

    pub(in crate::bootstrap) fn answers(&self, status: u16, body: Value) {
        *self.answer.lock().unwrap() = (status, body);
    }

    pub(in crate::bootstrap) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

fn complete(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    body.len() >= length
}

pub(in crate::bootstrap) fn granted(token: &str) -> Value {
    json!({"access_token":token,"token_type":"Bearer","expires_in":300})
}

fn secret(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn block(endpoint: &str, audience: &str) -> Value {
    json!({"tokenEndpoint":endpoint,"clientIdRef":"secret:file/client",
        "clientAssertionKeyRef":"secret:file/key","clientAssertionAudience":audience,
        "resource":RESOURCE})
}

/// The client as an installation names it, with its secrets in private files.
fn account(endpoint: &str, audience: &str) -> (tempfile::TempDir, Account) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    secret(&root, "client", CLIENT);
    secret(&root, "key", fixtures::ED25519_PRIVATE_JWK);
    let resolver = SecretResolver::new([SecretProvider::File], root).unwrap();
    let settings = serde_json::from_value(block(endpoint, audience)).unwrap();
    let account = Accounts::default().get(&settings, &Arc::new(resolver));
    (dir, account)
}

/// Let the pause after a failure end now.
async fn end_the_pause(account: &Account) {
    account.0.state.lock().await.paused_until = None;
}

/// A service that checks the signature, the audience and the single use of
/// each client assertion.
async fn sign_in_service(subject: &str, lifetime: u64) -> TestAuthorizationServer {
    let client = TestClient::new(CLIENT)
        .with_public_jwk(fixtures::ed25519_pair().1)
        .with_resource(RESOURCE)
        .with_service_subject(subject)
        .with_token_lifetime(Duration::from_secs(lifetime));
    TestAuthorizationServer::builder()
        .client(client)
        .start()
        .await
}

async fn all(account: &Account, steps: usize) -> Vec<Result<BearerToken, TokenError>> {
    let steps: Vec<_> = (0..steps)
        .map(|_| {
            let account = account.clone();
            tokio::spawn(async move { account.bearer_token().await })
        })
        .collect();
    let mut answers = Vec::new();
    for step in steps {
        answers.push(step.await.unwrap());
    }
    answers
}

#[tokio::test]
async fn all_steps_share_one_request_and_its_token() {
    let issuer = Peer::start(200, granted("first")).await;
    let (_dir, account) = account(&issuer.origin, "https://issuer.test");
    assert!(all(&account, 16).await.iter().all(Result::is_ok));
    assert_eq!(issuer.asked(), 1);
}

#[tokio::test]
async fn an_absent_sign_in_service_gets_no_storm_of_requests() {
    let issuer = Peer::start(503, json!({})).await;
    let (_dir, account) = account(&issuer.origin, "https://issuer.test");
    for answer in all(&account, 16).await {
        assert_eq!(answer.unwrap_err(), TokenError::Unavailable);
    }
    assert_eq!(issuer.asked(), 1);
    // It is back. The first step that asks brings the token for all.
    issuer.answers(200, granted("second"));
    end_the_pause(&account).await;
    assert!(all(&account, 16).await.iter().all(Result::is_ok));
    assert_eq!(issuer.asked(), 2);
}

#[tokio::test]
async fn a_step_that_gives_up_leaves_the_request_to_the_others() {
    let issuer = Peer::start(200, granted("first")).await;
    let (_dir, account) = account(&issuer.origin, "https://issuer.test");
    let hurried = tokio::time::timeout(Duration::from_millis(50), account.bearer_token()).await;
    assert!(hurried.is_err());
    account.bearer_token().await.unwrap();
    assert_eq!(issuer.asked(), 1);
}

#[tokio::test]
async fn a_refused_client_is_reported_once_and_goes_on_after_its_repair() {
    let logs = CapturedDiagnosticLogs::default();
    // Holds for this thread, and with it for the request in its own task.
    let _guard = tracing::dispatcher::set_default(&logs.subscriber());
    let issuer = sign_in_service("flow", 300).await;
    let (dir, account) = account(&issuer.token_endpoint(), &issuer.issuer());
    secret(dir.path(), "key", fixtures::ED25519_ROTATED_PRIVATE_JWK);
    for _ in 0..3 {
        // For a step this is an absence, and never a refusal that holds it.
        let answer = account.bearer_token().await;
        assert_eq!(answer.unwrap_err(), TokenError::Unavailable);
        end_the_pause(&account).await;
    }
    let text = logs.text();
    assert_eq!(text.matches("Flow gets no token").count(), 1, "{text}");
    assert!(text.contains("WARN") && text.contains(&issuer.token_endpoint()));
    for private in [CLIENT, "secret:file", "eyJ", "f4QIxnAyRWzhuBOmNRgv"] {
        assert!(!text.contains(private), "{text}");
    }
    secret(dir.path(), "key", fixtures::ED25519_PRIVATE_JWK);
    account.bearer_token().await.unwrap();
}

#[tokio::test]
async fn a_renewed_token_names_the_same_account() {
    // After one second less than the margin of 30 seconds is left.
    let issuer = sign_in_service("flow", 31).await;
    let (_dir, flow) = account(&issuer.token_endpoint(), &issuer.issuer());
    let mut request = request();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let token = flow.bearer_token().await.unwrap();
        seen.push(token.authorization_header_value());
        let caller = Caller::of(token);
        if seen.len() == 1 {
            request.protected["prepared"] = json!({"caller":caller.id().unwrap()});
        }
        assert!(!caller.changed(&request));
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    seen.dedup();
    assert_eq!(seen.len(), 3);
    // Another service knows the same client as somebody else.
    let elsewhere = sign_in_service("somebody-else", 300).await;
    let (_dir, other) = account(&elsewhere.token_endpoint(), &elsewhere.issuer());
    let caller = Caller::of(other.bearer_token().await.unwrap());
    assert!(caller.changed(&request));
}

#[tokio::test]
async fn a_token_that_an_owner_refuses_is_replaced_once() {
    let issuer = Peer::start(200, granted("first")).await;
    let (_dir, account) = account(&issuer.origin, "https://issuer.test");
    let started = Instant::now();
    account.bearer_token().await.unwrap();
    assert_eq!(account.renew(started).await, Ok(true));
    account.bearer_token().await.unwrap();
    assert_eq!(issuer.asked(), 2);
    // A step that began before gets the fresh token without a new request.
    assert_eq!(account.renew(started).await, Ok(true));
    account.bearer_token().await.unwrap();
    assert_eq!(issuer.asked(), 2);
    // The fresh token was refused too.
    assert_eq!(account.renew(Instant::now()).await, Ok(false));
}

#[tokio::test]
async fn a_token_that_one_owner_refuses_serves_the_others_until_a_fresh_one_is_there() {
    let issuer = Peer::start(200, granted("first")).await;
    let (_dir, account) = account(&issuer.origin, "https://issuer.test");
    let present = async || {
        let token = account.bearer_token().await.unwrap();
        token.authorization_header_value()
    };
    let started = Instant::now();
    let first = present().await;
    issuer.answers(503, json!({}));
    // The second question falls into the pause.
    for _ in 0..2 {
        let answer = account.renew(started).await;
        assert_eq!(answer, Err(TokenError::Unavailable));
        assert_eq!(present().await, first);
        assert_eq!(issuer.asked(), 2);
    }
    issuer.answers(200, granted("second"));
    end_the_pause(&account).await;
    assert_eq!(account.renew(started).await, Ok(true));
    assert_ne!(present().await, first);
    assert_eq!(issuer.asked(), 3);
}

#[test]
fn only_the_same_client_and_grant_share_a_token() {
    let settings = |change: &dyn Fn(&mut Value)| {
        let mut block = block("https://issuer.test/token", "https://issuer.test");
        change(&mut block);
        serde_json::from_value::<PrivateKeyJwtClient>(block).unwrap()
    };
    let resolver = Arc::new(SecretResolver::disabled());
    let accounts = Accounts::default();
    let first = accounts.get(&settings(&|_| {}), &resolver);
    let shared = accounts.clone().get(&settings(&|_| {}), &resolver);
    assert!(Arc::ptr_eq(&first.0, &shared.0));
    for (field, value) in [
        ("scopes", json!(["write"])),
        ("resource", json!("urn:example:archive")),
        ("clientIdRef", json!("secret:file/another")),
    ] {
        let other = accounts.get(&settings(&|block| block[field] = value.clone()), &resolver);
        assert!(!Arc::ptr_eq(&first.0, &other.0), "{field}");
    }
}

fn request() -> Invocation {
    Invocation {
        run: uuid::Uuid::from_u128(1),
        step: String::new(),
        operation: "receiver.notify".into(),
        operation_key: "request-42".into(),
        destination: "breg.local_office".into(),
        audience: "urn:office".into(),
        service_role: "address-notifier".into(),
        binding_revision: String::new(),
        call: json!({}),
        protected: json!({"steps":{}}),
        deadline_seconds: None,
    }
}

/// The credential becomes a client, and everything else stays.
fn sign_in_with_client(receiver: &mut Value, issuer: &Peer) {
    let grant = receiver["operations"]["notify"].as_object_mut().unwrap();
    grant.remove("tokenRef");
    let client = block(&issuer.origin, "https://issuer.test");
    grant.insert("privateKeyJwt".into(), client);
}

/// The installed host with one operation at `office` that signs in at `issuer`.
pub(in crate::bootstrap) fn host(
    root: &Path,
    office: &Peer,
    issuer: &Peer,
) -> (Dispatch, Invocation) {
    let paths = carry::deployment(root, "1", false);
    secret(root, "client", CLIENT);
    secret(root, "key", fixtures::ED25519_PRIVATE_JWK);
    let (site, runtime) = carry::changed(&paths, |receiver| {
        receiver["endpoint"] = json!(office.origin);
        sign_in_with_client(receiver, issuer);
    });
    let bound = site
        .bind(&runtime, None, Deployment::Current, &mut None)
        .unwrap();
    let plan = runtime.plan.checked();
    let input = json!({"eventId":"change-42","recordRef":"resident-7"});
    let mut request = request();
    let state = plan
        .begin(&request.run.to_string(), "notify", &input, 0)
        .unwrap();
    let pending = plan
        .decide(&state, 0, registry_flow_core::Stimulus::Wake)
        .unwrap();
    let intent = &pending.intents[0];
    request.call = plan.invocation("notify", &intent.call).unwrap();
    request.step = intent.occurrence.key().unwrap();
    request.binding_revision = runtime.plan.package().binding_revision().unwrap();
    request.protected = json!({"process":"notify","procedure":intent.process,
        "occurrence":intent.occurrence,"step":intent.call.step,"roles":intent.roles,"steps":{}});
    let by_revision = OnceLock::new();
    let owners = BTreeMap::from([(request.binding_revision.clone(), bound)]);
    assert!(by_revision.set(owners).is_ok());
    let checks = Default::default();
    let host = Dispatch {
        site,
        by_revision,
        checks,
    };
    (host, request)
}

#[tokio::test]
async fn refuses_cross_binding_before_using_a_credential() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, carry::register_metadata()).await;
    let issuer = Peer::start(200, granted("first")).await;
    let (host, request) = host(&root, &office, &issuer);
    let (owner, request) = host.owner(&request).unwrap();
    for field in [
        "audience",
        "operation",
        "destination",
        "serviceRole",
        "bindingRevision",
        "step",
        "extra",
    ] {
        let mut changed = json!(request);
        if field == "extra" {
            changed["call"]["values"]["street"] = json!("disallowed");
        } else {
            changed[field] = json!("elsewhere");
        }
        let other = serde_json::from_value(changed).unwrap();
        assert!(!owner.permits(&other).await);
        assert!(owner.prepare(&other).await.is_err());
        let answer = owner.observe(&other, Mode::Dispatch, None).await;
        if field == "extra" {
            // The grant is correct, but the operation did not declare this input.
            assert!(matches!(answer, Observation::Invalid));
        } else {
            assert!(matches!(answer, Observation::Denied));
        }
    }
    assert_eq!((office.asked(), issuer.asked()), (0, 0));
    assert!(owner.permits(&request).await);
    assert_eq!((office.asked(), issuer.asked()), (1, 1));
}

fn refuse_account(office: &Peer) {
    refuse(
        office,
        BRegProblemCode::ProfileNotAuthorized,
        403,
        "Forbidden",
    );
}

fn refuse_sign_in(office: &Peer) {
    refuse(
        office,
        BRegProblemCode::AuthenticationRefused,
        401,
        "Unauthorized",
    );
}

fn refuse(office: &Peer, code: BRegProblemCode, status: u16, title: &str) {
    office.answers(status,json!({
        "type":format!("https://id.registrystack.org/problems/registry-breg/{}",code.code().replace('.', "/")),
        "title":title,"status":status,"detail":code.detail(),"code":code.code(),
        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
    }));
}

#[tokio::test]
async fn an_operation_without_a_token_waits_before_its_owner_is_asked() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, carry::register_metadata()).await;
    let issuer = Peer::start(503, json!({})).await;
    let (host, request) = host(&root, &office, &issuer);
    let account = host.site.account(&request.operation).unwrap();
    assert_eq!(host.access(&request).await, Err(Error::NoToken));
    // A client that the sign-in service refuses is no refusal of the owner.
    issuer.answers(401, json!({"error":"invalid_client"}));
    end_the_pause(&account).await;
    assert_eq!(host.access(&request).await, Err(Error::NoToken));
    issuer.answers(200, granted("first"));
    end_the_pause(&account).await;
    assert_eq!(office.asked(), 0);
    assert_eq!(host.access(&request).await, Ok(()));
    assert_eq!(office.asked(), 1);
}

#[tokio::test]
async fn an_owner_that_refuses_the_token_gets_one_fresh_token() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, carry::register_metadata()).await;
    let issuer = Peer::start(200, granted("first")).await;
    let (host, request) = host(&root, &office, &issuer);
    host.access(&request).await.unwrap();
    assert!(host.prepare(&request).await.unwrap().is_none());
    let checked = office.asked();
    refuse_account(&office);
    for (mode, asked) in [(Mode::Dispatch, 2), (Mode::Dispatch, 3), (Mode::Lookup, 4)] {
        let answer = host.observe(&request, mode, None).await;
        assert!(matches!(answer, Observation::Denied));
        assert_eq!((office.asked() - checked, issuer.asked()), (asked, 2));
    }
}

#[tokio::test]
async fn a_start_without_a_token_names_the_operation_and_the_cause() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, json!({})).await;
    let issuer = Peer::start(503, json!({})).await;
    let (host, request) = host(&root, &office, &issuer);
    let account = host.site.account(&request.operation).unwrap();
    let said = async |error| {
        let missing = host.site.missing_token(&request.operation).await;
        host.site.unusable(&request.operation, &error, missing)
    };
    let away = said(Error::NoToken).await;
    assert_eq!(away.path, "/providers/receiver/operations/notify");
    assert!(away.message.contains("gives no usable answer"));
    issuer.answers(401, json!({"error":"invalid_client"}));
    end_the_pause(&account).await;
    let refused = said(Error::NoToken).await;
    assert!(
        refused.message.contains("invalid_client"),
        "{}",
        refused.message
    );
    issuer.answers(200, granted("first"));
    end_the_pause(&account).await;
    // With a token it is the owner that refuses, is away or has changed.
    for (error, message) in [
        (Error::Denied, "does not allow the client"),
        (Error::Unavailable, "gives no usable answer"),
        (Error::Incompatible, "does not fit"),
    ] {
        let problem = said(error).await;
        assert!(problem.message.contains("receiver.notify"));
        assert!(problem.message.contains(message), "{}", problem.message);
    }
    for problem in [away, refused] {
        assert!(problem.message.contains("receiver.notify"));
        for private in [CLIENT, "secret:", issuer.origin.as_str()] {
            assert!(!format!("{problem:?}").contains(private));
        }
    }
}

#[tokio::test]
async fn an_owner_that_refuses_the_token_waits_while_no_fresh_one_comes() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, carry::register_metadata()).await;
    let issuer = Peer::start(200, granted("first")).await;
    let (host, request) = host(&root, &office, &issuer);
    host.access(&request).await.unwrap();
    assert!(host.prepare(&request).await.unwrap().is_none());
    let checked = office.asked();
    refuse_account(&office);
    issuer.answers(503, json!({}));
    // Neither a refusal that holds the run nor a second request.
    for (mode, asked) in [(Mode::Dispatch, 1), (Mode::Lookup, 2)] {
        let answer = host.observe(&request, mode, None).await;
        assert!(matches!(answer, Observation::Unknown));
        assert_eq!((office.asked() - checked, issuer.asked()), (asked, 2));
    }
}

/// The register refuses every token, also the fresh one. Each call goes again
/// later, and none of them is an answer about the request.
#[tokio::test]
async fn a_register_that_refuses_the_sign_in_is_asked_again_until_it_accepts() {
    let logs = CapturedDiagnosticLogs::default();
    let _guard = tracing::dispatcher::set_default(&logs.subscriber());
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(200, carry::register_metadata()).await;
    let issuer = Peer::start(200, granted("first")).await;
    let (host, request) = host(&root, &office, &issuer);
    host.access(&request).await.unwrap();
    assert!(host.prepare(&request).await.unwrap().is_none());
    let checked = office.asked();
    refuse_sign_in(&office);
    // One fresh token, and then one question for each try.
    for (tries, asked) in [(0, 2), (1, 5), (2, 8)] {
        let access = host.access(&request).await;
        assert_eq!(access, Err(Error::NoToken), "{tries}");
        assert_eq!((office.asked() - checked, issuer.asked()), (asked, 2));
        let read = host.observe(&request, Mode::Dispatch, None).await;
        assert!(matches!(read, Observation::NotDispatched), "{tries}");
        let lookup = host.observe(&request, Mode::Lookup, None).await;
        assert!(matches!(lookup, Observation::Unknown), "{tries}");
    }
    let text = logs.text();
    let said = text.matches("refuses the sign-in of Flow").count();
    assert_eq!(said, 1, "{text}");
    assert!(text.contains("receiver.notify"), "{text}");
    assert!(!text.contains("eyJ") && !text.contains(CLIENT), "{text}");
    office.answers(200, carry::register_metadata());
    assert_eq!(host.access(&request).await, Ok(()));
    // What the register withdraws still stops the run for a person.
    refuse_account(&office);
    assert_eq!(host.access(&request).await, Err(Error::Denied));
}

/// A read and a refused send took nothing. Of a send that was denied, also in
/// an earlier part of the same try, only its owner knows what became of it.
#[test]
fn a_refused_sign_in_leaves_open_what_a_denied_send_did() {
    use super::super::without_sign_in;
    for (answer, mode, reads, denied_before, unsent) in [
        (Observation::Refused, Mode::Dispatch, false, false, true),
        (Observation::Refused, Mode::Dispatch, false, true, false),
        (Observation::Denied, Mode::Dispatch, false, false, false),
        (Observation::Denied, Mode::Dispatch, true, true, true),
        (Observation::Denied, Mode::ResumeUpload, false, false, false),
        (Observation::Denied, Mode::Lookup, true, false, false),
        (Observation::Denied, Mode::Close, false, false, false),
    ] {
        let seen = without_sign_in(&answer, mode, reads, denied_before);
        assert_eq!(matches!(seen, Observation::NotDispatched), unsent);
        assert_eq!(matches!(seen, Observation::Unknown), !unsent);
    }
}

/// An owner whose tries end as listed. It may have taken a request and denied
/// a further call of the same try, as a store does that checks a new access.
struct Tries(Mutex<Vec<Observation>>);

#[async_trait]
impl Owner for Tries {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn observe(&self, _: &Invocation, _: Mode, _: Option<&Acceptance>) -> Observation {
        self.0.lock().unwrap().remove(0)
    }
}

/// The answer to a first dispatch, for a worker that counts a request which
/// never left as unsent.
async fn dispatched(tries: Vec<Observation>, signs_in: bool) -> Observation {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let office = Peer::start(500, json!({})).await;
    let issuer = Peer::start(200, granted("first")).await;
    let (mut host, request) = host(&root, &office, &issuer);
    let bound = host.by_revision.get_mut().unwrap();
    let bound = bound.get_mut(&request.binding_revision).unwrap();
    bound.owner =
        crate::ProductOwner::new(bound.plan.package(), &request.binding_revision).unwrap();
    let step = bound.plan.checked().processes["notify"].steps
        [request.protected["step"].as_str().unwrap()]
    .clone();
    let owner = Arc::new(Tries(Mutex::new(tries)));
    bound
        .owner
        .install_component("notify", &step, owner.clone())
        .unwrap();
    host.access(&request).await.unwrap();
    if !signs_in {
        issuer.answers(503, json!({}));
    }
    let answer = host.observe(&request, Mode::Dispatch, None).await;
    assert!(owner.0.lock().unwrap().is_empty());
    answer
}

#[tokio::test]
async fn a_denied_account_leaves_open_whether_its_request_was_taken() {
    let answer = dispatched(vec![Observation::Denied], false).await;
    assert!(matches!(answer, Observation::Unknown));
    for again in [
        Observation::NotDispatched,
        Observation::Busy {
            retry_after_seconds: Some(1),
            limit: None,
        },
        Observation::Refused,
        Observation::RecipientIssuerUnknown,
        Observation::OtherAccount,
        Observation::ReturnUnavailable,
    ] {
        let answer = dispatched(vec![Observation::Denied, again], true).await;
        assert!(matches!(answer, Observation::Unknown));
    }
    let answer = dispatched(vec![Observation::Denied, Observation::Denied], true).await;
    assert!(matches!(answer, Observation::Denied));
}

/// What the host makes of a refusal. The tests of each owner module show which
/// answers are one.
#[tokio::test]
async fn a_refused_request_counts_as_unsent() {
    let answer = dispatched(vec![Observation::Refused], false).await;
    assert!(matches!(answer, Observation::NotDispatched));
    let tries = vec![Observation::Refused, Observation::NotDispatched];
    let answer = dispatched(tries, true).await;
    assert!(matches!(answer, Observation::NotDispatched));
}

/// An earlier installation with a token, and the next one with a client.
fn switch(
    root: &Path,
    issuer: &Peer,
    change: impl FnOnce(&mut Value),
) -> ((Site, Runtime), (Site, Runtime)) {
    secret(root, "client", CLIENT);
    secret(root, "key", fixtures::ED25519_PRIVATE_JWK);
    let earlier = carry::changed(&carry::deployment(root, "1", false), |receiver| {
        receiver["operations"]["notify"]["tokenRef"] = json!("secret:file/token");
    });
    let next = carry::changed(&carry::deployment(root, "2", false), |receiver| {
        sign_in_with_client(receiver, issuer);
        change(receiver);
    });
    (earlier, next)
}

#[tokio::test]
async fn an_upgrade_may_go_from_a_token_to_a_client_of_the_same_account() {
    let issuer = Peer::start(200, granted(tokens::RENEWED)).await;
    for (token, status, refused) in [
        (Some(tokens::FLOW), 200, None),
        (
            Some(tokens::OTHER),
            200,
            Some((Error::Denied, "another account")),
        ),
        (
            Some("opaque"),
            200,
            Some((Error::Denied, "does not name its account")),
        ),
        (
            None,
            200,
            Some((
                Error::Denied,
                "earlier tokenRef of receiver.notify gives no token",
            )),
        ),
        (
            Some(tokens::FLOW),
            503,
            Some((
                Error::NoToken,
                "privateKeyJwt of receiver.notify gives no token",
            )),
        ),
    ] {
        let dir = carry::fixture();
        let root = dir.path().canonicalize().unwrap();
        issuer.answers(status, granted(tokens::RENEWED));
        secret(&root, "token", token.unwrap_or(tokens::FLOW));
        let ((mut old, prior), (active, current)) = switch(&root, &issuer, |_| {});
        if token.is_none() {
            fs::remove_file(root.join("token")).unwrap();
        }
        let switched = check_prior(&active, &old, &current, &prior, &mut None).unwrap();
        assert_eq!(switched, ["receiver.notify"]);
        let token = old.token(&switched[0]).unwrap();
        let answer = active.same_account(token, &switched[0]).await;
        let Some((error, reason)) = refused else {
            answer.unwrap();
            // What is open goes on with the client. The token has served.
            old.adopt_credentials(&active);
            let grant = old.grant(&switched[0]).unwrap();
            assert!(grant.token_ref.is_none() && grant.private_key_jwt.is_some());
            continue;
        };
        assert_eq!(answer, Err(error));
        let refusal = active.refusal.get().unwrap();
        assert!(refusal.message.contains(reason), "{}", refusal.message);
        assert_eq!(
            refusal.path,
            "/providers/receiver/operations/notify/privateKeyJwt"
        );
        for private in [tokens::FLOW, tokens::OTHER, CLIENT, "secret:"] {
            assert!(!format!("{refusal:?}").contains(private));
        }
    }
}

#[tokio::test]
async fn a_change_to_a_client_moves_nothing_else_of_the_connection() {
    let dir = carry::fixture();
    let root = dir.path().canonicalize().unwrap();
    let issuer = Peer::start(200, granted(tokens::FLOW)).await;
    let ((old, prior), (active, current)) = switch(&root, &issuer, |receiver| {
        receiver["operations"]["notify"]["attemptTimeoutMilliseconds"] = json!(3000);
    });
    assert_eq!(
        check_prior(&active, &old, &current, &prior, &mut None),
        Err(Error::Denied)
    );
    let refusal = active.refusal.get().unwrap();
    assert!(refusal.message.contains("changes something else too"));
}

#[tokio::test]
async fn an_upgrade_may_go_back_to_a_token_of_the_same_account() {
    let issuer = Peer::start(200, granted(tokens::FLOW)).await;
    for (token, refused) in [
        (tokens::RENEWED, None),
        (tokens::OTHER, Some("another account")),
        ("opaque", Some("another account")),
    ] {
        let dir = carry::fixture();
        let root = dir.path().canonicalize().unwrap();
        let ((active, current), (mut old, prior)) = switch(&root, &issuer, |_| {});
        secret(&root, "token", token);
        let switched = check_prior(&active, &old, &current, &prior, &mut None).unwrap();
        assert_eq!(switched, ["receiver.notify"]);
        let token = old.token(&switched[0]).unwrap();
        let answer = active.same_account(token, &switched[0]).await;
        let Some(reason) = refused else {
            answer.unwrap();
            old.adopt_credentials(&active);
            let grant = old.grant(&switched[0]).unwrap();
            assert!(grant.token_ref.is_some() && grant.private_key_jwt.is_none());
            continue;
        };
        assert_eq!(answer, Err(Error::Denied));
        let refusal = active.refusal.get().unwrap();
        assert!(refusal.message.contains(reason), "{}", refusal.message);
        assert_eq!(
            refusal.path,
            "/providers/receiver/operations/notify/tokenRef"
        );
    }
}

/// Each installation keeps its secrets in a directory of its own.
#[tokio::test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn the_earlier_token_is_needed_until_the_move_to_a_client_is_applied() {
    let dir = carry::register_fixture().await;
    let root = dir.path().canonicalize().unwrap();
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let issuer = Peer::start(200, granted(tokens::RENEWED)).await;
    secret(&root, "token", tokens::FLOW);
    let original = carry::deployment(&root, "1", false);
    carry::changed(&original, |receiver| {
        receiver["operations"]["notify"]["tokenRef"] = json!("secret:file/token");
    });
    let next = |version| {
        let paths = carry::deployment(&root, version, false);
        carry::changed(&paths, |receiver| sign_in_with_client(receiver, &issuer));
        carry::secrets_in(&paths.1, &vault);
        paths
    };
    let (second, third) = (next("2"), next("3"));
    // The new installation knows the token of the first one nowhere.
    for entry in fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() && !path.ends_with("token") {
            fs::copy(&path, vault.join(path.file_name().unwrap())).unwrap();
        }
    }
    secret(&vault, "client", CLIENT);
    secret(&vault, "key", fixtures::ED25519_PRIVATE_JWK);
    let (_db, api, user) = carry::activate_original(&original).await;
    carry::admit(&api, &user).await;

    fs::remove_file(root.join("token")).unwrap();
    let answer = carry::upgrade(&second, &[&original], None).await;
    assert!(matches!(answer, Err(Error::Denied)));
    secret(&root, "token", tokens::FLOW);
    let report = carry::upgrade(&second, &[&original], None).await.unwrap();
    let approved = report["planDigest"].as_str();
    carry::upgrade(&second, &[&original], approved)
        .await
        .unwrap();

    // Nobody needs the token now, for this version or for a later one that
    // keeps the client.
    fs::remove_file(root.join("token")).unwrap();
    let again = carry::upgrade(&second, &[&original], None).await.unwrap();
    assert_eq!(again["inventory"]["incompatible"], json!([]));
    carry::upgrade(&third, &[&original, &second], None)
        .await
        .unwrap();
}

/// Two earlier installations name the same client in secret providers of their
/// own. Each one is asked for itself.
#[tokio::test]
#[ignore = "requires a fresh loopback FLOW_TEST_DATABASE_URL"]
async fn an_earlier_client_is_read_from_its_own_secret_providers() {
    let dir = carry::register_fixture().await;
    let root = dir.path().canonicalize().unwrap();
    let vault = root.join("vault");
    fs::create_dir(&vault).unwrap();
    let issuer = Peer::start(200, granted(tokens::RENEWED)).await;
    secret(&root, "client", CLIENT);
    secret(&root, "key", fixtures::ED25519_PRIVATE_JWK);
    secret(&root, "token", tokens::FLOW);
    let with_client = |version| {
        let paths = carry::deployment(&root, version, false);
        carry::changed(&paths, |receiver| sign_in_with_client(receiver, &issuer));
        paths
    };
    let (original, second) = (with_client("1"), with_client("2"));
    let third = carry::deployment(&root, "3", false);
    carry::changed(&third, |receiver| {
        receiver["operations"]["notify"]["tokenRef"] = json!("secret:file/token");
    });
    carry::secrets_in(&second.1, &vault);
    let (_db, api, user) = carry::activate_original(&original).await;
    carry::admit(&api, &user).await;

    carry::upgrade(&third, &[&original], None).await.unwrap();
    // The second one has no client in its own directory. That of the first
    // does not stand in for it.
    let answer = carry::upgrade(&third, &[&original, &second], None).await;
    assert!(matches!(answer, Err(Error::Denied)));
    secret(&vault, "client", CLIENT);
    secret(&vault, "key", fixtures::ED25519_PRIVATE_JWK);
    carry::upgrade(&third, &[&original, &second], None)
        .await
        .unwrap();
}
