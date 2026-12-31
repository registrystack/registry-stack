// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_platform_crypto::{
    jws::{parse_compact_jws, JwsLimits},
    PublicJwk, SigningAlgorithm,
};
use registry_platform_testing::ReservedPort;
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

/// A child and the ports that stay reserved for it until it has stopped.
struct ChildProcess(Child, #[allow(dead_code)] Vec<ReservedPort>);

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
    let reserved = ReservedPort::new();
    let address = reserved.address();
    config["listener"]["bind"] = json!(address.to_string());
    let runtime = scratch.join("breg.json");
    fs::write(&runtime, serde_json::to_vec(&config).unwrap()).unwrap();
    let mut child = ChildProcess(
        Command::new(binary)
            .args(["--posture", "development", "--runtime-config"])
            .arg(&runtime)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
        vec![reserved],
    );
    let product = format!("http://{address}");
    tokio::time::timeout(Duration::from_secs(60), async {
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

/// The store files `rstack dev` stages in a run's private root, which the
/// current Session's file provider resolves.
const STORE_FILES: [&str; 3] = [
    "session-runtime-url",
    "session-migration-url",
    "session-sealing-key",
];

/// The store block a current Session reads from those files.
const STORE_CONFIG: &str = "session:
  store:
    database:
      runtimeUrlRef: secret:file/session-runtime-url
      migrationUrlRef: secret:file/session-migration-url
      transport: loopback-plaintext
    sealingKeys:
      current:
        version: 1
        keyRef: secret:file/session-sealing-key
";

/// One disposable loopback role serves both references. Each journey seals
/// under a fresh raw key, so rows another journey left never open as its own.
fn stage_store_fixture(root: &std::path::Path, url: &str) {
    for name in &STORE_FILES[..2] {
        super::super::write_private(&root.join(name), url.as_bytes()).unwrap();
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    getrandom::fill(key.as_mut_slice()).unwrap();
    super::super::write_private(&root.join(STORE_FILES[2]), key.as_slice()).unwrap();
}

fn stage_test_store(root: &std::path::Path) {
    let Ok(url) = std::env::var("SESSION_TEST_DATABASE_URL").map(Zeroizing::new) else {
        panic!("SESSION_TEST_DATABASE_URL names a disposable loopback PostgreSQL role");
    };
    stage_store_fixture(root, &url);
}

#[test]
#[ignore = "requires the released v0.53.0 executable via REGISTRY_SESSION_BIN"]
fn released_session_signs_in_refreshes_and_revokes_at_the_run_issuer() {
    run_session_journey("0.53.0", None);
}

#[test]
#[ignore = "requires the current executable via REGISTRY_SESSION_BIN and SESSION_TEST_DATABASE_URL"]
fn preview_session_renews_after_access_expiry_and_revokes_on_sign_out() {
    run_session_journey(env!("CARGO_PKG_VERSION"), Some(RUN_ID));
}

#[test]
#[ignore = "requires REGISTRY_SESSION_BIN and a disposable SESSION_TEST_DATABASE_URL"]
fn a_preview_officer_gets_a_pass_and_a_resident_with_the_same_product_grant_is_refused() {
    use crate::session_run::{self, PreviewCallContext, SessionRuntime};

    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let run = root.join("run");
    crate::private_directory(&run).unwrap();
    stage_test_store(&run);
    for path in [
        "project/registry.yaml",
        "functions/assess/index.ts",
        "web/src/page.ts",
        "manifest.yaml",
    ] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "{}\n").unwrap();
    }
    fs::create_dir_all(root.join("web/public")).unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products: {breg: {projects: {permits: {path: project}}}}
ui: {project: web, output: dist}
roles:
  officer: {actorKind: human, accessProfiles: {breg: [reader]}}
  resident: {actorKind: human, accessProfiles: {breg: [reader]}}
functions:
  assess: {asCaller: [permits], callers: {page: {roles: [officer]}}}
",
    )
    .unwrap();
    let listener = loopback();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let person = |name| {
        json!({"subject":name, "client":"directory",
        "grants":{"breg":{"profile":"reader", "scopes":[SCOPE],"claims":{"registry_actor_kind":"human"}}}})
    };
    let mut input: RunInput = serde_json::from_value(json!({
        "run_id": RUN_ID, "project":root, "ttl_seconds":1800,
        "plan":{"issuer":origin,"products":[{"product":"breg","project":"project","audience":AUDIENCE}],
            "people":{"resident":person("resident"),"officer":person("officer")},
            "journeyFile":"dev-journeys.yaml",
            "preview":{"page":"/","actors":{"resident":{},"officer":{}}}},
        "schema_people":[], "breg_authority":{"principal":"sub","purpose":false,
          "requires_postgis":false,"encrypts_fields":false,"named_clients":[]},
        "casework_principals":{},"binaries":{}
    })).unwrap();
    let roles = crate::plan::person_roles(&json!({"people":{
        "resident":{"roles":["resident"]},"officer":{"roles":["officer"]}
    }}));
    let build = input
        .plan
        .preview
        .as_ref()
        .unwrap()
        .build_plan_for_issuer(&root, &input.plan, &roles, "run")
        .unwrap();
    let functions = build
        .session_functions(&input.plan, &BTreeMap::new())
        .unwrap()
        .unwrap();
    let (page, check, pass) = (
        ReservedPort::new(),
        ReservedPort::new(),
        ReservedPort::new(),
    );
    let public = format!("http://{}", page.address());
    let check_origin = format!("http://{}", check.address());
    let mut settings = SessionRuntime {
        run_id: RUN_ID,
        call_context: &PreviewCallContext::prepare(&run, &public).unwrap(),
        issuer: &origin,
        public: page.address(),
        check: check.address(),
        pass: Some(pass.address()),
        webhook: None,
        store: registry_platform_config::DatabaseTransport::LoopbackPlaintext,
        person_audience: build.product.person_audience(),
        modules: &build.session_modules(&input.plan).unwrap(),
        scopes: &[SCOPE.to_owned()],
        functions: Some(&functions),
        review: None,
        function_gateway: None,
    }
    .document(&run);
    build.bind_session_roles(&mut settings).unwrap();
    let file = run.join(session_run::RUNTIME_FILE);
    crate::write_private(&file, &serde_json::to_vec(&settings).unwrap()).unwrap();
    let secret = Zeroizing::new(random_id().unwrap());
    crate::write_private(&run.join(session_run::CLIENT_SECRET), secret.as_bytes()).unwrap();
    crate::write_private(
        &run.join(session_run::AUDIT_KEY),
        random_id().unwrap().as_bytes(),
    )
    .unwrap();
    input.preview = Some(crate::preview::Build {
        helper: Default::default(),
        plan: build,
    });
    let server = BrowserServer::start_preview(
        listener,
        Arc::new(input),
        Arc::new(Issuer::create(&run).unwrap()),
        BrowserClient::for_callback(
            session_run::CLIENT.to_owned(),
            secret,
            &public,
            session_run::CALLBACK_PATH,
        ),
        roles.into_keys().collect(),
        BTreeSet::from(["breg".to_owned()]),
        Vec::new(),
    )
    .unwrap();
    server.activate(clock().unwrap() + 1800);
    let mut session = ChildProcess(
        Command::new(std::env::var("REGISTRY_SESSION_BIN").unwrap())
            .args(["--posture", "development", "--runtime-config"])
            .arg(file)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
        vec![page, check, pass],
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let http = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    assert!(
                        session.0.try_wait().unwrap().is_none(),
                        "Session exited at startup"
                    );
                    if http
                        .get(format!("{check_origin}/healthz"))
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
            .expect("preview Session started");
            for (alias, expected) in [
                ("officer", StatusCode::OK),
                ("resident", StatusCode::FORBIDDEN),
            ] {
                let start = http
                    .get(format!("{public}/session/sign-in?return=%2F"))
                    .send()
                    .await
                    .unwrap();
                let state_name = format!("registry-signin-{RUN_ID}");
                let state = cookie(&start, &state_name);
                let page = http
                    .get(location(&start))
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap();
                let transaction = page
                    .split("name=\"transaction\" value=\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                let selection = http
                    .post(format!("{origin}/authorize"))
                    .form(&[("transaction", transaction), ("identity", alias)])
                    .send()
                    .await
                    .unwrap();
                let sso = selection.headers()[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap();
                let next = http
                    .get(location(&selection))
                    .header(header::COOKIE, &**state)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(next.status(), StatusCode::FOUND);
                let state = cookie(&next, &state_name);
                let roles = http
                    .get(location(&next))
                    .header(header::COOKIE, sso)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(roles.status(), StatusCode::SEE_OTHER);
                let callback = http
                    .get(location(&roles))
                    .header(header::COOKIE, &**state)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(callback.status(), StatusCode::OK);
                let cookie = cookie(&callback, &format!("registry-session-{RUN_ID}"));
                let reply = http
                    .post(format!("{check_origin}/check/api/functions/assess"))
                    .header(header::COOKIE, &**cookie)
                    .header("registry-client", "page")
                    .header(header::ORIGIN, &public)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(reply.status(), expected, "{alias}");
                assert_eq!(
                    reply.headers().contains_key("registry-call-pass"),
                    alias == "officer"
                );
                if alias == "resident" {
                    assert!(reply.text().await.unwrap().contains("session.refused"));
                }
            }
        });
}

#[test]
#[ignore = "requires REGISTRY_SESSION_BIN, SESSION_TEST_DATABASE_URL and a built TypeScript client"]
fn public_origin_signs_in_reads_writes_and_signs_out_via_the_preview_gateway() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("run");
    crate::private_directory(&root).unwrap();
    // `ProductRunner::start` stages these, and this journey does not call it.
    stage_test_store(&root);
    let artifact = scratch.path().join("preview");
    fs::create_dir(&artifact).unwrap();
    fs::create_dir(artifact.join("public")).unwrap();
    fs::write(artifact.join("public/index.html"), "<p>Preview</p>").unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/typescript");
    fs::copy(
        source.join("package.json"),
        scratch.path().join("package.json"),
    )
    .unwrap();
    // The preview runner imports the compiled memory store from ../dist.
    for directory in ["node_modules", "dist"] {
        std::os::unix::fs::symlink(source.join(directory), scratch.path().join(directory)).unwrap();
    }
    for entry in fs::read_dir(source.join("preview")).unwrap() {
        let entry = entry.unwrap();
        if entry.path().extension().is_some_and(|ext| ext == "mjs") {
            fs::copy(entry.path(), artifact.join(entry.file_name())).unwrap();
        }
    }
    fs::copy(
        source.join("preview/static-types.json"),
        artifact.join("static-types.json"),
    )
    .unwrap();
    let service = artifact.join("service.yaml");
    fs::write(&service, "synthetic browser fixture\n").unwrap();
    let digest = registry_platform_config::sha256_uri(&fs::read(&service).unwrap());
    let digest = digest.strip_prefix("sha256:").unwrap();
    let routes = json!({"get": [RECORDS], "post": [RECORDS]});
    let policy = json!({"page": "/", "functions": [], "actors": {"person": {"breg": routes}}});
    let product = json!({"id": "registry", "member": "registry", "project": ".", "audience": AUDIENCE,
        "profile": "directory-editor"});
    fs::write(
        artifact.join("manifest.json"),
        serde_json::to_vec(&json!({
            "version": crate::preview::VERSION, "declarationDigest": digest, "product": product,
            "preview": policy, "staticOutput": "public", "functions": [],
        }))
        .unwrap(),
    )
    .unwrap();
    let issuer_listener = loopback();
    let issuer_origin = format!("http://{}", issuer_listener.local_addr().unwrap());
    let product_listener = loopback();
    let product_origin = format!("http://{}", product_listener.local_addr().unwrap());
    let node = Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .unwrap();
    assert!(node.status.success());
    let node = String::from_utf8(node.stdout).unwrap();
    let input: RunInput = serde_json::from_value(json!({
        "run_id": RUN_ID, "project": artifact, "application_node": node.trim(),
        "session_binary": std::env::var("REGISTRY_SESSION_BIN").expect("absolute path to registry-session"),
        "public_origin": crate::parse_public_origin(PUBLIC_ORIGIN).unwrap(),
        "preview": {"helper": artifact.join("configure.mjs"), "plan": {
            "file": service, "workspaceRoot": artifact, "ui": {"project": ".", "output": "public"},
            "functions": {}, "functionProducts": {}, "preview": policy, "machineFunctions": [],
            "product": product, "declarationDigest": digest
        }},
        "ttl_seconds": 1800,
        "plan": {"issuer": issuer_origin,
            "personAudience": AUDIENCE,
            "products": [{"product": "breg", "project": ".", "audience": AUDIENCE}],
            "people": {"person": {"subject": SUBJECT, "client": PREVIEW_PERSON_CLIENT,
                "displayName": "Test Person",
                "grants": {"breg": {"profile": "directory-editor", "scopes": [SCOPE],
                    "claims": {"registry_actor_kind": "human", "jurisdiction": "zone-a",
                        "registry_purpose": "directory-administration"}}}}},
            "journeyFile": "dev-journeys.yaml",
            "preview": {"actor": "person", "page": "/", "breg": routes}},
        "schema_people": [],
        "breg_authority": {"principal": "registry_principal", "purpose": true,
            "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
        "casework_principals": {}, "binaries": {}
    })).unwrap();
    let terminate = AtomicBool::new(false);
    let mut runner =
        crate::products::ProductRunner::new(Arc::new(input), &root, &terminate).unwrap();
    // The test role is a plain loopback PostgreSQL URL.
    runner.assume_staged_session_store(
        registry_platform_config::DatabaseTransport::LoopbackPlaintext,
    );
    let issuer = Arc::new(Issuer::create(&root).unwrap());
    let jwk = serde_json::from_value(issuer.public_jwks()["keys"][0].clone()).unwrap();
    let server = runner
        .prepare_preview_browser(issuer_listener, issuer)
        .unwrap();
    let authorization = crate::preview::PreviewAuthorization {
        services: BTreeMap::new(),
    };
    let urls = BTreeMap::from([("breg".to_owned(), product_origin)]);
    let prepared = runner
        .prepare_application(&urls, Some((&artifact, &authorization)))
        .unwrap();
    let upstream = runner
        .start_session_preview(prepared, &urls)
        .unwrap()
        .origin;
    let document: Value =
        serde_json::from_slice(&fs::read(root.join(crate::session_run::RUNTIME_FILE)).unwrap())
            .unwrap();
    let check = format!("http://{}", document["checkListener"].as_str().unwrap());
    assert_eq!(document["publicOrigin"], PUBLIC_ORIGIN);
    server.activate(clock().unwrap() + 1800);
    product_listener.set_nonblocking(true).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let discovery = http
            .get(format!("{issuer_origin}/.well-known/openid-configuration"))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(discovery["issuer"], document["issuer"]["id"]);
        for (discovered, configured) in [
            ("authorization_endpoint", "authorization"),
            ("end_session_endpoint", "endSession"),
            ("token_endpoint", "token"),
            ("jwks_uri", "jwks"),
            ("revocation_endpoint", "revocation"),
        ] {
            assert_eq!(discovery[discovered], document["issuer"][configured]);
        }
        public_gateway_journey(
            &http,
            product_listener,
            &upstream,
            &check,
            &issuer_origin,
            &jwk,
        )
        .await;
    });
    runner.stop().unwrap();
}

const PUBLIC_ORIGIN: &str = "https://preview.example.test";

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
    let (public_port, check_port) = (ReservedPort::new(), ReservedPort::new());
    let public_address = public_port.address();
    let check_address = check_port.address();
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
        let http = registry_platform_httputil::reqwest_client_builder()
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
        // The released executable keeps sessions in memory and reads no store.
        let store_config = namespace.map_or("", |_| {
            stage_test_store(&secrets);
            STORE_CONFIG
        });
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
  retentionDays: 90
{store_config}",
                secrets.display(),
                audit.join("log.jsonl").display()
            ),
        )
        .unwrap();
        let breg = start_breg(scratch.path(), &origin, &jwks, &http, preview).await;
        let product = breg.as_ref().map(|(_, origin)| origin.as_str());
        let mut session = ChildProcess(
            Command::new(binary)
                .args(["--posture", "development", "--runtime-config"])
                .arg(&runtime)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
            vec![public_port, check_port],
        );
        let check = format!("http://{check_address}");
        tokio::time::timeout(Duration::from_secs(60), async {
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
        let issuer_cookie = cookie(&selected, &cookie_name(RUN_ID, false));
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
    product: TcpListener,
    upstream: &str,
    check: &str,
    issuer: &str,
    jwk: &PublicJwk,
) {
    let product = tokio::net::TcpListener::from_std(product).unwrap();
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

    let start = browser(Method::GET, "/session/sign-in?return=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::FOUND);
    secure(&start);
    let state = cookie(&start, &format!("__Host-registry-signin-{RUN_ID}"));
    let authorize = path_on_public_origin(&start);
    let picker = browser(Method::GET, &authorize).send().await.unwrap();
    assert_eq!(picker.status(), StatusCode::OK);
    assert_eq!(picker.headers()[header::REFERRER_POLICY], "same-origin");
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
    let issuer_path = format!("; Path={}; Secure", crate::session_run::ISSUER_PREFIX);
    assert!(selected.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .ends_with(&issuer_path));
    let issuer_cookie = cookie(&selected, &cookie_name(RUN_ID, true));
    let callback = browser(Method::GET, &path_on_public_origin(&selected))
        .header(header::COOKIE, &**state)
        .send()
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::OK);
    secure(&callback);
    let session = cookie(&callback, &format!("__Host-registry-session-{RUN_ID}"));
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

    let refused = browser(Method::GET, "/_rstack/issuer/logout")
        .query(&[
            ("client_id", crate::session_run::CLIENT),
            ("post_logout_redirect_uri", PUBLIC_ORIGIN),
        ])
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, &**issuer_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(refused.headers().get(header::SET_COOKIE).is_none());

    let sign_out = browser(Method::POST, "/session/sign-out")
        .header(header::COOKIE, &**session)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .send()
        .await
        .unwrap();
    assert_eq!(sign_out.status(), StatusCode::SEE_OTHER);
    secure(&sign_out);
    for site in [None, Some("cross-site"), Some("none")] {
        let mut request = browser(Method::GET, &path_on_public_origin(&sign_out))
            .header(header::COOKIE, &**issuer_cookie);
        if let Some(site) = site {
            request = request.header("sec-fetch-site", site);
        }
        let refused = request.send().await.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        assert!(refused.headers().get(header::SET_COOKIE).is_none());
    }
    let logout = browser(Method::GET, &path_on_public_origin(&sign_out))
        .header("sec-fetch-site", "same-origin")
        .header(header::COOKIE, &**issuer_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    secure(&logout);
    assert!(logout.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .ends_with(&issuer_path));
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
            sign_in_return: "/".to_owned(),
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

#[test]
fn store_fixture_names_one_role_twice_and_seals_under_a_fresh_key() {
    let url = "postgresql://session_test@127.0.0.1/session_test?sslmode=disable";
    let mut keys = Vec::new();
    for _ in 0..2 {
        let root = tempfile::tempdir().unwrap();
        stage_store_fixture(root.path(), url);
        for name in STORE_FILES {
            let mode = fs::metadata(root.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        for name in &STORE_FILES[..2] {
            assert_eq!(fs::read_to_string(root.path().join(name)).unwrap(), url);
        }
        let key = fs::read(root.path().join(STORE_FILES[2])).unwrap();
        assert_eq!(key.len(), 32);
        keys.push(key);
    }
    assert_ne!(keys[0], keys[1]);
}
