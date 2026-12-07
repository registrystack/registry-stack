// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_crypto::{
    jws::{parse_compact_jws, JwsLimits},
    PublicJwk, SigningAlgorithm,
};
use std::{
    fs,
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

const AUDIENCE: &str = "urn:test:people";
const CLIENT: &str = "session-app";
const PREVIEW_PERSON_CLIENT: &str = "cli-client";
const SUBJECT: &str = "synthetic-directory-editor";
const SCOPE: &str = "registry:directory:write";
const RECORDS: &str = "/v1/records/contacts";
const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

struct ChildProcess(Child);

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn loopback() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn location(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn cookie(response: &reqwest::Response, name: &str) -> Zeroizing<String> {
    Zeroizing::new(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok()?.split(';').next())
            .find(|pair| {
                pair.split_once('=')
                    .is_some_and(|(key, value)| key == name && !value.is_empty())
            })
            .expect("Session set the expected cookie")
            .to_owned(),
    )
}

struct Revocation {
    status: StatusCode,
    digest: RefreshDigest,
}

struct GrantBridge {
    http: reqwest::Client,
    origin: String,
    issued: UnboundedSender<Zeroizing<String>>,
    revoked: UnboundedSender<Revocation>,
}

// Observe the two test credentials in memory while forwarding the real issuer's
// token replies unchanged. The revocation relay confirms which token Session
// revoked before the journey probes either credential.
async fn relay_token(State(bridge): State<Arc<GrantBridge>>, body: Bytes) -> Response {
    let upstream = bridge
        .http
        .post(format!("{}/token", bridge.origin))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("run issuer token response");
    let status = upstream.status();
    let headers = upstream.headers().clone();
    let body = upstream.bytes().await.expect("run issuer token body");
    if status == StatusCode::OK {
        let answer: Value = serde_json::from_slice(&body).expect("run issuer token JSON");
        let refresh = answer["refresh_token"]
            .as_str()
            .expect("refresh in token reply");
        bridge
            .issued
            .send(Zeroizing::new(refresh.to_owned()))
            .expect("journey receiver");
    }
    (status, headers, body).into_response()
}

async fn relay_revoke(State(bridge): State<Arc<GrantBridge>>, body: Bytes) -> Response {
    let form = parse_form(std::str::from_utf8(&body).unwrap()).unwrap();
    let digest = Sha256::digest(form["token"].as_bytes()).into();
    let upstream = bridge
        .http
        .post(format!("{}/revoke", bridge.origin))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("run issuer revocation response");
    let status = upstream.status();
    bridge
        .revoked
        .send(Revocation { status, digest })
        .expect("journey receiver");
    status.into_response()
}

fn verify_product_read(
    headers: &HeaderMap,
    jwk: &PublicJwk,
    origin: &str,
    preview: bool,
) -> Option<String> {
    let bearer = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    let signed = parse_compact_jws(bearer, &JwsLimits::default()).ok()?;
    let payload = signed.verify(jwk, &[SigningAlgorithm::Es256]).ok()?;
    let claims: Value = serde_json::from_slice(payload).ok()?;
    (claims["iss"] == origin
        && claims["aud"] == AUDIENCE
        && claims["sub"] == SUBJECT
        && claims["client_id"]
            == if preview {
                PREVIEW_PERSON_CLIENT
            } else {
                CLIENT
            }
        && (!preview || claims["rstack_dev_actor"] == "person")
        && claims["scope"] == SCOPE
        && claims["exp"].as_u64()? > clock().ok()?)
    .then(|| claims["jti"].as_str().map(str::to_owned))
    .flatten()
}

// The optional BReg config is the JSON representation of an authenticated
// release's generated runtime for a disposable minimal-example dev run.
async fn start_breg(
    scratch: &std::path::Path,
    origin: &str,
    jwks: &Value,
    http: &reqwest::Client,
    preview: bool,
) -> Option<(ChildProcess, String)> {
    let template = std::env::var_os("FU54_BREG_RUNTIME_JSON")?;
    let binary =
        std::env::var_os("BREG_BIN").expect("absolute BREG_BIN with FU54_BREG_RUNTIME_JSON");
    assert!(std::path::Path::new(&binary).is_absolute());
    let mut config: Value = serde_json::from_slice(&fs::read(template).unwrap()).unwrap();
    let oidc = &mut config["authentication"]["oidc"]["issuers"]["main"];
    oidc["issuer"] = json!(origin);
    oidc["audience"] = json!(AUDIENCE);
    oidc["allowedClients"] = json!([if preview {
        PREVIEW_PERSON_CLIENT
    } else {
        CLIENT
    }]);
    let secret_root = config["secretProviders"]["file"]["root"].as_str().unwrap();
    // Write only to the fixture run's own secret directory. The old server
    // uses a different JWKS file and continues to own the isolated database.
    let jwks_name = format!("fu54-jwks-{}", uuid::Uuid::new_v4());
    super::super::write_private(
        &std::path::Path::new(secret_root).join(&jwks_name),
        &serde_json::to_vec(jwks).unwrap(),
    )
    .unwrap();
    config["authentication"]["oidc"]["issuers"]["main"]["jwksSource"]["documentRef"] =
        json!(format!("secret:file/{jwks_name}"));
    config["audit"]["path"] = json!(scratch.join("audit").join("breg.jsonl"));
    let listener = loopback();
    let address = listener.local_addr().unwrap();
    config["listener"]["bind"] = json!(address.to_string());
    let runtime = scratch.join("breg.json");
    fs::write(&runtime, serde_json::to_vec(&config).unwrap()).unwrap();
    drop(listener);
    let mut child = ChildProcess(
        Command::new(binary)
            .args(["--posture", "development", "--runtime-config"])
            .arg(&runtime)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let product = format!("http://{address}");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "released BReg exited at startup"
            );
            if http.get(format!("{product}{RECORDS}")).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("released BReg started");
    Some((child, product))
}

async fn product_read(
    http: &reqwest::Client,
    breg: Option<&str>,
    headers: &HeaderMap,
    jwk: &PublicJwk,
    origin: &str,
    preview: bool,
) -> String {
    let jti = verify_product_read(headers, jwk, origin, preview)
        .expect("product-shaped authenticated read");
    if let Some(breg) = breg {
        let response = http
            .get(format!("{breg}{RECORDS}"))
            .header(
                header::AUTHORIZATION,
                headers[header::AUTHORIZATION].clone(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "released BReg authenticated list"
        );
    }
    jti
}

#[test]
#[ignore = "requires the released v0.53.0 executable via REGISTRY_SESSION_BIN"]
fn released_session_signs_in_refreshes_and_revokes_at_the_run_issuer() {
    run_session_journey("0.53.0", None);
}

#[test]
#[ignore = "requires the current executable via REGISTRY_SESSION_BIN"]
fn preview_session_renews_after_access_expiry_and_revokes_on_sign_out() {
    run_session_journey(env!("CARGO_PKG_VERSION"), Some(RUN_ID));
}

fn run_session_journey(expected_version: &str, namespace: Option<&str>) {
    let preview = namespace.is_some();
    let binary =
        std::env::var_os("REGISTRY_SESSION_BIN").expect("absolute path to registry-session");
    assert!(std::path::Path::new(&binary).is_absolute());
    let version = Command::new(&binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    let reported = String::from_utf8_lossy(&version.stdout);
    assert!(
        reported.trim() == format!("registry-session {expected_version}")
            || (namespace.is_some()
                && reported.trim() == format!("registry-session {expected_version}-dev")),
        "unexpected Session version: {reported}"
    );

    let scratch = tempfile::tempdir().unwrap();
    let issuer_listener = loopback();
    let origin = format!("http://{}", issuer_listener.local_addr().unwrap());
    let public_listener = loopback();
    let check_listener = loopback();
    let public_address = public_listener.local_addr().unwrap();
    let check_address = check_listener.local_addr().unwrap();
    let public = format!("http://{public_address}");
    let secret = Zeroizing::new(random_id().unwrap());
    let input: RunInput = serde_json::from_value(json!({
        "run_id": RUN_ID, "project": "/project",
        "ttl_seconds": 1800,
        "plan": {"issuer": origin,
            "personAudience": AUDIENCE,
            "products": [{"product": "breg", "project": ".", "audience": AUDIENCE}],
            "people": {"person": {"subject": SUBJECT, "client": PREVIEW_PERSON_CLIENT,
                "displayName": "Test Person",
                "grants": {"breg": {"profile": "directory-editor", "scopes": [SCOPE],
                    "claims": {"registry_actor_kind": "human", "jurisdiction": "zone-a",
                        "registry_purpose": "directory-administration"}}}}},
            "journeyFile": "dev-journeys.yaml"},
        "schema_people": [],
        "breg_authority": {"principal": "registry_principal", "purpose": true,
            "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
        "casework_principals": {}, "binaries": {}
    }))
    .unwrap();
    let issuer = Arc::new(Issuer::create(scratch.path()).unwrap());
    let jwks = issuer.public_jwks();
    let jwk: PublicJwk = serde_json::from_value(jwks["keys"][0].clone()).unwrap();
    let client = BrowserClient::for_callback(
        CLIENT.to_owned(),
        secret.clone(),
        &public,
        "/session/callback",
    );
    let input = Arc::new(input);
    let server = if preview {
        BrowserServer::start_preview(
            issuer_listener,
            input,
            issuer,
            client,
            ["person".to_owned()].into_iter().collect(),
            ["breg".to_owned()].into_iter().collect(),
            Vec::new(),
        )
    } else {
        BrowserServer::start(issuer_listener, input, issuer, client)
    }
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let (issued, mut tokens) = unbounded_channel();
        let (revoked, mut revocations) = unbounded_channel();
        let relay = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let relay_origin = format!("http://{}", relay.local_addr().unwrap());
        let bridge = Router::new()
            .route("/token", axum::routing::post(relay_token))
            .route("/revoke", axum::routing::post(relay_revoke))
            .with_state(Arc::new(GrantBridge {
                http: http.clone(),
                origin: origin.clone(),
                issued,
                revoked,
            }));
        let relay_task = tokio::spawn(async move { axum::serve(relay, bridge).await.unwrap() });

        let secrets = scratch.path().join("secrets");
        fs::create_dir(&secrets).unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
        for (name, value) in [
            ("client", secret.clone()),
            ("audit", Zeroizing::new(random_id().unwrap())),
        ] {
            let file = secrets.join(name);
            fs::write(&file, value.as_bytes()).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let audit = scratch.path().join("audit");
        fs::create_dir(&audit).unwrap();
        fs::set_permissions(&audit, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = scratch.path().join("session.yaml");
        let namespace_config = namespace
            .map(|run| format!("cookieNamespace: {run}\n"))
            .unwrap_or_default();
        let state_cookie_name = namespace.map_or_else(
            || "__Host-registry-signin".to_owned(),
            |run| format!("registry-signin-{run}"),
        );
        let session_cookie_name = namespace.map_or_else(
            || "__Host-registry-session".to_owned(),
            |run| format!("registry-session-{run}"),
        );
        fs::write(
            &runtime,
            format!(
                "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
listener:
  bind: {public_address}
  tlsTermination: development-loopback
checkListener: {check_address}
{namespace_config}publicOrigin: {public}
secretProviders:
  file:
    root: '{}'
issuer:
  id: {origin}
  authorization: {origin}/authorize
  endSession: {origin}/logout
  token: {relay_origin}/token
  revocation: {relay_origin}/revoke
  jwks: {origin}/jwks
personAudience: {AUDIENCE}
modules:
  - id: registry
    product: breg
    prefix: /api/registry/
    audience: person
pages:
  - prefix: /staff/
    signIn: staff
signIns:
  staff:
    clientId: {CLIENT}
    clientSecretRef: secret:file/client
    scopes: [{SCOPE}]
audit:
  hashKeyRef: secret:file/audit
  path: '{}'
",
                secrets.display(),
                audit.join("log.jsonl").display()
            ),
        )
        .unwrap();
        let breg = start_breg(scratch.path(), &origin, &jwks, &http, preview).await;
        let product = breg.as_ref().map(|(_, origin)| origin.as_str());
        drop((public_listener, check_listener));
        let mut session = ChildProcess(
            Command::new(binary)
                .args(["--posture", "development", "--runtime-config"])
                .arg(&runtime)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let check = format!("http://{check_address}");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(
                    session.0.try_wait().unwrap().is_none(),
                    "released Session exited at startup"
                );
                if http
                    .get(format!("{check}/healthz"))
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("released Session started");

        // Give the initial access token a short real expiry. After code exchange,
        // use the normal run end for the refresh test, while retaining the signed exp.
        let first_expiry = clock().unwrap() + 5;
        server.activate(first_expiry);
        let start = http
            .get(format!("{public}/session/sign-in?return=%2Fstaff%2F"))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::FOUND, "Session sign-in start");
        let state = cookie(&start, &state_cookie_name);
        let picker = http.get(location(&start)).send().await.unwrap();
        assert_eq!(picker.status(), StatusCode::OK, "run issuer authorization");
        let page = picker.text().await.unwrap();
        let transaction = page
            .split("name=\"transaction\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let selected = http
            .post(format!("{origin}/authorize"))
            .form(&[("transaction", transaction), ("identity", "person")])
            .send()
            .await
            .unwrap();
        assert_eq!(
            selected.status(),
            StatusCode::SEE_OTHER,
            "run issuer person selection"
        );
        let callback = http
            .get(location(&selected))
            .header(header::COOKIE, &**state)
            .send()
            .await
            .unwrap();
        assert_eq!(
            callback.status(),
            StatusCode::OK,
            "released Session callback"
        );
        let session = cookie(&callback, &session_cookie_name);
        let first_refresh = tokens
            .try_recv()
            .expect("code exchange issued a refresh token");
        server.activate(clock().unwrap() + 1800);

        let read = || {
            http.get(format!("{check}/check/api/registry{RECORDS}"))
                .header(header::COOKIE, &**session)
                .header("registry-client", "page")
                .send()
        };
        let initial = read().await.unwrap();
        assert_eq!(
            initial.status(),
            StatusCode::OK,
            "Session admitted initial product read"
        );
        let initial_jti =
            product_read(&http, product, initial.headers(), &jwk, &origin, preview).await;
        if namespace.is_some() {
            let missing = http
                .get(format!("{check}/check/api/functions/missing"))
                .header(header::COOKIE, &**session)
                .header("registry-client", "page")
                .send()
                .await
                .unwrap();
            assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        }
        while clock().unwrap() <= first_expiry {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Session expires its access cache using monotonic time and the expires_in
        // value it received. Allow for the fractional second at issuance.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(verify_product_read(initial.headers(), &jwk, &origin, preview).is_none());
        let refreshed = read().await.unwrap();
        assert_eq!(
            refreshed.status(),
            StatusCode::OK,
            "Session admitted read after access expiry"
        );
        let renewed_jti =
            product_read(&http, product, refreshed.headers(), &jwk, &origin, preview).await;
        assert_ne!(initial_jti, renewed_jti);
        let current_refresh = tokens
            .try_recv()
            .expect("Session refreshed its access token");

        let sign_out = http
            .post(format!("{public}/session/sign-out"))
            .header(header::COOKIE, &**session)
            .header(header::ORIGIN, &public)
            .send()
            .await
            .unwrap();
        assert_eq!(
            sign_out.status(),
            StatusCode::SEE_OTHER,
            "Session signed out"
        );
        assert_eq!(read().await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let revocation = tokio::time::timeout(Duration::from_secs(5), revocations.recv())
            .await
            .expect("Session sent revocation")
            .expect("revocation observed");
        assert_eq!(revocation.status, StatusCode::OK);
        let current_digest: RefreshDigest = Sha256::digest(current_refresh.as_bytes()).into();
        assert!(
            revocation.digest == current_digest,
            "Session revoked its current refresh token"
        );

        for refresh in [first_refresh, current_refresh] {
            let refused = http
                .post(format!("{origin}/token"))
                .form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", CLIENT),
                    ("client_secret", secret.as_str()),
                    ("refresh_token", refresh.as_str()),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                refused.json::<Value>().await.unwrap()["error"],
                "invalid_grant"
            );
        }
        let issuer_logout = location(&sign_out);
        let parsed = Url::parse(&issuer_logout).unwrap();
        assert_eq!(parsed.origin().ascii_serialization(), origin);
        assert_eq!(parsed.path(), "/logout");
        let issuer_cookie = cookie(&selected, &cookie_name(RUN_ID));
        let issuer_return = http
            .get(issuer_logout)
            .header(header::COOKIE, &**issuer_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(issuer_return.status(), StatusCode::SEE_OTHER);
        assert_eq!(issuer_return.headers()[header::CACHE_CONTROL], "no-store");
        let signed_out = location(&issuer_return);
        assert_eq!(signed_out, format!("{public}/session/signed-out"));
        let landing = http.get(signed_out).send().await.unwrap();
        assert_eq!(landing.status(), StatusCode::OK);
        relay_task.abort();
    });
}
