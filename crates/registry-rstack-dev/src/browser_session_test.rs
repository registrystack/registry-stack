// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_crypto::{
    jws::{parse_compact_jws, JwsLimits},
    PublicJwk, SigningAlgorithm,
};
use reqwest::Method;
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
    run_session_journey("0.53.0", None, false);
}

#[test]
#[ignore = "requires the current executable via REGISTRY_SESSION_BIN"]
fn preview_session_renews_after_access_expiry_and_revokes_on_sign_out() {
    run_session_journey(env!("CARGO_PKG_VERSION"), Some(RUN_ID), false);
}

#[test]
#[ignore = "requires REGISTRY_SESSION_BIN and installed TypeScript client dependencies"]
fn public_origin_signs_in_reads_writes_and_signs_out_via_the_preview_gateway() {
    run_session_journey(env!("CARGO_PKG_VERSION"), Some(RUN_ID), true);
}

const PUBLIC_ORIGIN: &str = "https://preview.example.test";

fn run_session_journey(expected_version: &str, namespace: Option<&str>, public_preview: bool) {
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
    let session_upstream = format!("http://{public_address}");
    let public = if public_preview {
        PUBLIC_ORIGIN.to_owned()
    } else {
        session_upstream.clone()
    };
    let browser_issuer = if public_preview {
        format!("{public}{}", crate::session_run::ISSUER_PREFIX)
    } else {
        origin.clone()
    };
    let module_prefix = if public_preview {
        "/registry/registry/"
    } else {
        "/api/registry/"
    };
    let secret = Zeroizing::new(random_id().unwrap());
    let input: RunInput = serde_json::from_value(json!({
        "run_id": RUN_ID, "project": "/project",
        "public_origin": public_preview.then_some(PUBLIC_ORIGIN),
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
  authorization: {browser_issuer}/authorize
  endSession: {browser_issuer}/logout
  token: {relay_origin}/token
  revocation: {relay_origin}/revoke
  jwks: {origin}/jwks
personAudience: {AUDIENCE}
modules:
  - id: registry
    product: breg
    prefix: {module_prefix}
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

        if public_preview {
            server.activate(clock().unwrap() + 1800);
            let discovery = http
                .get(format!("{origin}/.well-known/openid-configuration"))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap();
            assert_eq!(discovery["issuer"], origin);
            assert_eq!(
                discovery["authorization_endpoint"],
                format!("{browser_issuer}/authorize")
            );
            assert_eq!(
                discovery["end_session_endpoint"],
                format!("{browser_issuer}/logout")
            );
            assert_eq!(discovery["token_endpoint"], format!("{origin}/token"));
            assert_eq!(discovery["jwks_uri"], format!("{origin}/jwks"));
            assert_eq!(discovery["revocation_endpoint"], format!("{origin}/revoke"));
            public_gateway_journey(
                &http,
                scratch.path(),
                &session_upstream,
                &check,
                &origin,
                &jwk,
            )
            .await;
            relay_task.abort();
            return;
        }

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

async fn public_gateway_journey(
    http: &reqwest::Client,
    scratch: &std::path::Path,
    session_upstream: &str,
    check: &str,
    issuer: &str,
    jwk: &PublicJwk,
) {
    use std::io::{BufRead, BufReader};

    let product = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let product_origin = format!("http://{}", product.local_addr().unwrap());
    let verifier_issuer = issuer.to_owned();
    let product_jwk = jwk.clone();
    let records = move |headers: HeaderMap| {
        let admitted = verify_product_read(&headers, &product_jwk, &verifier_issuer, true)
            .is_some()
            && !headers.contains_key(header::COOKIE);
        async move {
            if admitted {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::FORBIDDEN
            }
        }
    };
    let router = Router::new().route(RECORDS, get(records.clone()).post(records));
    let product_task = tokio::spawn(async move { axum::serve(product, router).await.unwrap() });

    let public_directory = scratch.join("public");
    fs::create_dir(&public_directory).unwrap();
    fs::write(public_directory.join("index.html"), "<p>Preview</p>").unwrap();
    let preview =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/typescript/preview");
    let script = r#"
const [directory, publicDirectory, sessionUpstream, checkOrigin, issuerUpstream, breg, publicOrigin, runId, records] = process.argv.slice(1)
const { startPreviewGateway } = await import(directory + '/gateway.mjs')
const { createSessionGateway } = await import(directory + '/session-gateway.mjs')
const products = { registry: { origin: breg, kind: 'breg', actorProfiles: { person: 'directory-editor' } } }
const session = createSessionGateway({
    publicOrigin: sessionUpstream, checkOrigin, products, actorProfiles: { person: 'directory-editor' },
    sessionCookieNames: ['registry-session-' + runId, 'registry-signin-' + runId],
})
const gateway = await startPreviewGateway({
    origin: null, publicOrigin, issuerUpstream, runId, port: 0, productId: 'registry', breg, publicDirectory,
    session, sessionProducts: products,
    preview: { page: '/', functions: [], actors: { person: { breg: { get: [records], post: [records] } } } },
})
console.log(gateway.origin)
"#;
    let mut gateway = ChildProcess(
        Command::new("node")
            .args(["--input-type=module", "--eval", script])
            .arg(preview)
            .arg(public_directory)
            .args([
                session_upstream,
                check,
                issuer,
                &product_origin,
                PUBLIC_ORIGIN,
                RUN_ID,
                RECORDS,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut upstream = String::new();
    BufReader::new(gateway.0.stdout.take().unwrap())
        .read_line(&mut upstream)
        .unwrap();
    let upstream = upstream.trim();
    assert!(upstream.starts_with("http://127.0.0.1:"));
    let browser = |method, path: &str| {
        http.request(method, format!("{upstream}{path}"))
            .header(header::HOST, "preview.example.test")
    };
    let path_on_public_origin = |response: &reqwest::Response| {
        let location = location(response);
        assert!(location.starts_with(&format!("{PUBLIC_ORIGIN}/")));
        location[PUBLIC_ORIGIN.len()..].to_owned()
    };
    let secure = |response: &reqwest::Response| {
        let mut cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .peekable();
        assert!(cookies.peek().is_some(), "expected a browser cookie");
        for cookie in cookies {
            let cookie = cookie.to_str().unwrap();
            assert!(cookie.contains("; Secure") && cookie.contains("; HttpOnly"));
            assert!(cookie.contains("; SameSite=Lax") && !cookie.contains("Domain="));
        }
    };

    let start = browser(Method::GET, "/session/sign-in?return=%2Fstaff%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::FOUND);
    secure(&start);
    let state = cookie(&start, &format!("registry-signin-{RUN_ID}"));
    let authorize = path_on_public_origin(&start);
    let picker = browser(Method::GET, &authorize).send().await.unwrap();
    assert_eq!(picker.status(), StatusCode::OK);
    let page = picker.text().await.unwrap();
    let action = format!("{}/authorize", crate::session_run::ISSUER_PREFIX);
    assert!(page.contains(&format!("action=\"{action}\"")));
    let transaction = page
        .split("name=\"transaction\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let selected = browser(Method::POST, &action)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .form(&[("transaction", transaction), ("identity", "person")])
        .send()
        .await
        .unwrap();
    assert_eq!(selected.status(), StatusCode::SEE_OTHER);
    secure(&selected);
    let issuer_cookie = cookie(&selected, &cookie_name(RUN_ID));
    let callback = browser(Method::GET, &path_on_public_origin(&selected))
        .header(header::COOKIE, &**state)
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::OK);
    secure(&callback);
    let session = cookie(&callback, &format!("registry-session-{RUN_ID}"));
    let records = format!("/registry/registry{RECORDS}");
    for method in [Method::GET, Method::POST] {
        let answer = browser(method, &records)
            .header(header::COOKIE, &**session)
            .header(header::ORIGIN, PUBLIC_ORIGIN)
            .header("registry-client", "page")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::NO_CONTENT);
    }
    let foreign = browser(Method::GET, &records)
        .header(header::COOKIE, &**session)
        .header(header::ORIGIN, "https://foreign.example.test")
        .header("registry-client", "page")
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let foreign = http
        .get(format!("{upstream}{records}"))
        .header(header::HOST, "foreign.example.test")
        .header(header::COOKIE, &**session)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .header("registry-client", "page")
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);

    let sign_out = browser(Method::POST, "/session/sign-out")
        .header(header::COOKIE, &**session)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .send()
        .await
        .unwrap();
    assert_eq!(sign_out.status(), StatusCode::SEE_OTHER);
    secure(&sign_out);
    let logout = browser(Method::GET, &path_on_public_origin(&sign_out))
        .header(header::COOKIE, &**issuer_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    secure(&logout);
    let landing = browser(Method::GET, &path_on_public_origin(&logout))
        .send()
        .await
        .unwrap();
    assert_eq!(landing.status(), StatusCode::OK);
    let read = browser(Method::GET, &records)
        .header(header::COOKIE, &**session)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .header("registry-client", "page")
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::UNAUTHORIZED);

    let mut journeys = crate::journey_session::JourneySessions::new(
        Some(crate::journey_session::Config {
            public_origin: PUBLIC_ORIGIN.to_owned(),
            gateway_upstream: Some(upstream.to_owned()),
            check_origin: check.to_owned(),
            issuer_origin: issuer.to_owned(),
            external: false,
            sign_in_return: "/staff/".to_owned(),
            casework_prefix: "/registry/registry/".to_owned(),
            casework_rewrite: None,
            run_id: RUN_ID.to_owned(),
        }),
        http.clone(),
    );
    let authorization = journeys
        .authorization("person", &Method::GET, &records)
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, authorization);
    assert!(verify_product_read(&headers, jwk, issuer, true).is_some());
    journeys.sign_out_all().await.unwrap();
    product_task.abort();
}
