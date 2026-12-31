// SPDX-License-Identifier: Apache-2.0

//! Separate owner processes, each with a fresh project, private secrets,
//! loopback listener and isolated schema. Test code reads owner counts but
//! uses public clients for all business actions.
use chrono::Utc;
use registry_document_generation_client::{
    DocumentGenerationClient, DocumentGenerationClientConfig,
};
use registry_documents_client::{DocumentsClient, DocumentsClientConfig, LocalId, PolicyBinding};
use registry_documents_core::DocumentsProject;
use registry_flow_delivery::{documents::Store, notices::Sender};
use registry_notifications_client::NotificationsClientConfig;
use registry_platform_config::package::{verify_package, PackageLimits};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_httputil::{client::BearerToken, PeerPolicy};
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextPerson, CallContextSigner, CallContextSigningInput,
    TXN_TOKEN_HEADER,
};
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key, ReservedPort,
};
use serde_json::json;
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::time::sleep;
use uuid::Uuid;

mod gateway;
mod verifier;
pub use gateway::Gateway;
pub use verifier::Verifier;

const PEER: PeerPolicy = PeerPolicy::AcceptDevelopmentPeer;
pub const ISSUER: &str = "https://issuer.example.test";

/// Signs the call contexts that a Session sends with the calls of a person.
pub struct Session(CallContextSigner);

impl Session {
    pub fn new() -> Self {
        let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        key.kid = Some("session".to_owned());
        Self(CallContextSigner::from_private_jwk("https://session.example.test", key).unwrap())
    }
}

const MOVED_ISSUER: &str = "https://moved.example.test";

pub fn documents_client(origin: &str) -> DocumentsClient {
    DocumentsClient::new(DocumentsClientConfig::new(origin.parse().unwrap(), PEER)).unwrap()
}

pub struct Issuer(PrivateJwk);

impl Issuer {
    pub fn new() -> Self {
        Self(access_token_test_key(jsonwebtoken::Algorithm::ES256))
    }

    fn token(
        &self,
        product: &str,
        sub: &str,
        client: &str,
        scope: &str,
        kind: &str,
    ) -> BearerToken {
        self.token_of(ISSUER, product, sub, client, scope, kind)
    }

    fn token_of(
        &self,
        issuer: &str,
        product: &str,
        sub: &str,
        client: &str,
        scope: &str,
        kind: &str,
    ) -> BearerToken {
        let now = Utc::now().timestamp();
        let token = sign_compact_jwt_with_key(
            &self.0,
            "at+jwt",
            self.0.kid.as_deref().unwrap(),
            json!({
                "iss":issuer,"aud":format!("urn:example:{product}"),"client_id":client,"sub":sub,
                "iat":now,"exp":now+300,"scope":scope,"registry_actor_kind":kind,
            }),
        );
        BearerToken::new(token).unwrap()
    }
    pub fn render(&self) -> BearerToken {
        self.token(
            "document-generation",
            "city-office",
            "certificate-worker",
            "document-generation:render",
            "service",
        )
    }
    pub fn store(&self) -> BearerToken {
        self.token(
            "documents",
            "city-office",
            "certificate-worker",
            "documents:custody",
            "service",
        )
    }
    /// Another account that may store: the office at a sign-in service that
    /// moved, or another office at the first one.
    pub fn other_store(&self, moved: bool) -> BearerToken {
        let (issuer, subject, client) = if moved {
            (MOVED_ISSUER, "city-office", "moved-certificate-worker")
        } else {
            (ISSUER, "city-archive", "certificate-worker")
        };
        self.token_of(
            issuer,
            "documents",
            subject,
            client,
            "documents:custody",
            "service",
        )
    }
    pub fn reader(&self, subject: &str) -> BearerToken {
        self.token(
            "documents",
            subject,
            "counter-portal",
            "documents:read",
            "human",
        )
    }
    pub fn notices(&self) -> BearerToken {
        self.token(
            "notifications",
            "city-office",
            "certificate-worker",
            "notifications:send",
            "service",
        )
    }
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn copy(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let e = entry.unwrap();
        let p = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &p)
        } else {
            fs::copy(e.path(), p).unwrap();
        }
    }
}

fn binary(name: &str) -> Command {
    let dir = std::env::var_os("FLOW_TEST_BIN_DIR")
        .expect("set FLOW_TEST_BIN_DIR to the built product binaries");
    Command::new(Path::new(&dir).join(name))
}

fn run(cmd: &mut Command) {
    let out = cmd.output().expect("run product CLI");
    assert!(
        out.status.success(),
        "{} failed: {}",
        cmd.get_program().to_string_lossy(),
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Deployment {
    service: Service,
    root: TempDir,
    port: ReservedPort,
    digest: String,
    db: Option<(tokio_postgres::Client, String)>,
}

/// An address where nobody listens.
pub fn closed_origin() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", port.local_addr().unwrap())
}

pub fn renderer(origin: &str) -> DocumentGenerationClient {
    DocumentGenerationClient::new(DocumentGenerationClientConfig::new(origin), PEER).unwrap()
}

pub fn sender(origin: &str) -> Sender {
    Sender::new(
        "messaging.counter",
        NotificationsClientConfig::new(origin.parse().unwrap(), PEER),
    )
    .unwrap()
}

impl Deployment {
    pub async fn start(name: &str, issuer: &Issuer, gateway: Option<&Gateway>) -> Self {
        Self::install(name, name, issuer, gateway, None, None).await
    }

    pub async fn permits(issuer: &Issuer) -> Self {
        Self::install("document-generation", "permits", issuer, None, None, None).await
    }

    pub async fn verified_documents(issuer: &Issuer, verifier: &Verifier) -> Self {
        Self::install("documents", "documents", issuer, None, Some(verifier), None).await
    }

    /// A store that verifies call contexts, as every store does whose
    /// documents a person opens on a page.
    pub async fn session_documents(issuer: &Issuer, session: &Session) -> Self {
        Self::install("documents", "documents", issuer, None, None, Some(session)).await
    }

    async fn install(
        name: &str,
        fixture: &str,
        issuer: &Issuer,
        gateway: Option<&Gateway>,
        verifier: Option<&Verifier>,
        session: Option<&Session>,
    ) -> Self {
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let home = root.path();
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).unwrap();
        let secrets = home.join("secrets");
        fs::create_dir(&secrets).unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(home.join("audit")).unwrap();
        let jwks = jwks_from_private_jwk(&issuer.0);
        private_file(
            &secrets.join("jwks.json"),
            &serde_json::to_vec(&jwks).unwrap(),
        );
        private_file(&secrets.join("audit-key"), secret().as_bytes());
        let port = ReservedPort::new();
        let bind = port.address();
        let source = home.join("source");
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        copy(&project.join("fixtures").join(fixture), &source);
        if name == "notifications" {
            copy(
                &project
                    .join("../../products/notifications/examples/starter/providers/sms-gateway"),
                &source.join("providers/sms-gateway"),
            );
        }
        let package = home.join("package");
        let cfg = home.join("runtime.yaml");
        let tool = if name == "document-generation" {
            "registry-document-generation".to_owned()
        } else {
            format!("{name}ctl")
        };
        let mut package_cmd = binary(&tool);
        package_cmd.arg("package");
        if name == "document-generation" {
            package_cmd.arg("--bundle");
        }
        run(package_cmd.arg(&source).arg("--output").arg(&package));
        let digest = verify_package(
            &package,
            &PackageLimits::default(),
            &format!("{tool} package"),
        )
        .unwrap()
        .digest()
        .to_owned();
        let mut runtime = json!({
            "apiVersion":format!("id.registrystack.org/formats/{name}/runtime/v1alpha1"),
            "kind":match name{"documents"=>"DocumentsRuntimeConfig","notifications"=>"NotificationsRuntimeConfig",_=>"DocumentGenerationRuntimeConfig"},
            "listener":{"bind":bind.to_string()},
            "package":{"root":package,"expectedDigest":digest},
            "secretProviders":{"file":{"root":secrets}},
            "authentication":{"oidc":{"issuers":{"main":{
                "issuer":ISSUER,"audience":format!("urn:example:{name}"),
                "allowedClients":"from-package","scopeClaim":"scope",
                "jwksSource":{"type":"static","documentRef":"secret:file/jwks.json"}
            }}}},
            "audit":{"path":home.join("audit/records.ndjson"),"retentionDays":90}
        });
        let db = if name == "document-generation" {
            runtime["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] =
                json!(["certificate-worker"]);
            None
        } else {
            let (db, schema, url) = database(name).await;
            private_file(&secrets.join("database"), url.as_str().as_bytes());
            runtime["identity"] = json!({"databaseId":format!("{name}-test")});
            runtime["listener"]["tlsTermination"] = json!("loopback-plaintext");
            runtime["listener"]["networkExposure"] = json!("private-address");
            runtime["database"] = json!({"runtimeUrlRef":"secret:file/database","migrationUrlRef":"secret:file/database","transport":"loopback-plaintext"});
            runtime["audit"]["hashKeyRef"] = json!("secret:file/audit-key");
            if name == "documents" {
                let issuers = &mut runtime["authentication"]["oidc"]["issuers"];
                issuers["main"]["allowedClients"] =
                    json!(["certificate-worker", "resident-portal", "counter-portal"]);
                let mut moved = issuers["main"].clone();
                moved["issuer"] = json!(MOVED_ISSUER);
                moved["allowedClients"] = json!(["moved-certificate-worker"]);
                issuers["moved"] = moved;
                runtime["storage"] = json!({"type":"database"});
                runtime["contentVerification"] = if let Some(verifier) = verifier {
                    private_file(&secrets.join("verifier"), verifier.token.as_bytes());
                    json!({"type":"http","url":verifier.url,"authorizationRef":"secret:file/verifier","policyId":"documents-default"})
                } else {
                    json!({"type":"disabled"})
                };
                runtime["cleanup"] = json!({"erasure":"active"});
                if let Some(Session(signer)) = session {
                    let keys = json!({"keys":[signer.public_jwk()]});
                    private_file(&secrets.join("session-keys"), keys.to_string().as_bytes());
                    runtime["authentication"]["callContext"] = json!({
                        "trustDomain":signer.trust_domain(),
                        "jwksSource":{"type":"static","documentRef":"secret:file/session-keys"}
                    });
                }
            } else {
                let gateway = gateway.expect("isolated SMS gateway");
                private_file(&secrets.join("gateway"), gateway.authorization.as_bytes());
                private_file(&secrets.join("callback"), gateway.key.as_bytes());
                runtime["providers"] = json!({"sms-gateway":{
                    "type":"http","baseUrl":format!("http://{}/v1/",gateway.bind),
                    "attemptTimeoutMilliseconds":5000,"maximumResponseBytes":16384,
                    "maximumConcurrentRequests":4,"redirects":"deny",
                    "authentication":{"type":"static-authorization","tokenRef":"secret:file/gateway"},
                    "callbackVerifier":{"type":"hmac-sha256-body","header":"x-gateway-signature",
                        "encoding":"hex","secretRef":"secret:file/callback"}
                }});
            }
            Some((db, schema))
        };
        fs::write(&cfg, serde_norway::to_string(&runtime).unwrap()).unwrap();
        let mut cmd = if name == "document-generation" {
            let mut render = binary(&tool);
            render.arg("serve");
            render
        } else {
            run(binary(&tool)
                .args(["apply", "--runtime-config"])
                .arg(&cfg)
                .args(["--posture", "development"]));
            binary(name)
        };
        cmd.arg("--runtime-config")
            .arg(&cfg)
            .args(["--posture", "development"]);
        if name != "document-generation" {
            cmd.arg("serve");
        }
        let mut service = Service(
            cmd.stdout(Stdio::null())
                .spawn()
                .expect("start installed service"),
        );
        wait_for_bind(bind, &mut service).await;
        Self {
            service,
            root,
            port,
            digest,
            db,
        }
    }

    pub fn render_client(&self) -> DocumentGenerationClient {
        renderer(&self.port.origin())
    }

    pub fn package_digest(&self) -> &str {
        &self.digest
    }

    pub fn documents_client(&self) -> DocumentsClient {
        documents_client(&self.port.origin())
    }

    pub fn policy() -> PolicyBinding {
        let project = DocumentsProject::decode(
            "documents.yaml",
            include_bytes!("../../fixtures/documents/documents.yaml"),
        )
        .unwrap()
        .value;
        let id = LocalId::new("issued_certificates").unwrap();
        project.document_policies[&id].binding(&id).unwrap()
    }

    pub fn store(&self) -> Store {
        Store::new(
            self.documents_client(),
            "documents.municipal",
            "city-office",
            Self::policy(),
            48,
        )
        .unwrap()
    }

    /// The store of a step that keeps a document, or that gives access for
    /// this many hours.
    pub fn independent_store(&self, hours: Option<u32>) -> Store {
        Self::custody(self.documents_client(), hours)
    }

    /// The same store behind an address where nothing answers.
    pub fn unreachable_store(hours: Option<u32>) -> Store {
        Self::custody(documents_client("http://127.0.0.1:9"), hours)
    }

    fn custody(client: DocumentsClient, hours: Option<u32>) -> Store {
        Store::independent(
            client,
            "documents.municipal",
            "city-office",
            Self::policy(),
            hours,
        )
        .unwrap()
    }

    /// Ask for the content on a page of `session`, as the person `subject`
    /// who signed in at `sign_in_issuer`.
    pub async fn open(
        &self,
        session: &Session,
        reader: &BearerToken,
        (subject, sign_in_issuer): (&str, &str),
        document: &str,
        version: &str,
    ) -> (u16, Vec<u8>) {
        let authorization = reader.authorization_header_value();
        let bearer = authorization
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let input = CallContextSigningInput {
            call_id: Uuid::new_v4().simple().to_string(),
            audience: "urn:example:documents".into(),
            call: CallContextCall::DirectPage {
                person: CallContextPerson {
                    subject: subject.into(),
                    sign_in_issuer: sign_in_issuer.into(),
                    sign_in: "sign-in".into(),
                },
            },
        };
        let context = session.0.sign(&input, bearer, 60).await.unwrap();
        let answer = registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}/v1/documents/{document}/versions/{version}/content",
                self.port.origin().trim_end_matches('/')
            ))
            .bearer_auth(bearer)
            .header(TXN_TOKEN_HEADER, context.as_str())
            .send()
            .await
            .unwrap();
        (
            answer.status().as_u16(),
            answer.bytes().await.unwrap().to_vec(),
        )
    }

    pub fn sender(&self) -> Sender {
        sender(&self.port.origin())
    }

    pub async fn count(&self, table: &str) -> i64 {
        assert!(table.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        self.db
            .as_ref()
            .unwrap()
            .0
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .unwrap()
            .get(0)
    }

    /// Change the owner's own rows, for a state that only time brings about.
    pub async fn set(&self, sql: &str) {
        self.db
            .as_ref()
            .unwrap()
            .0
            .batch_execute(sql)
            .await
            .unwrap();
    }

    pub fn audit(&self) -> String {
        fs::read_to_string(self.root.path().join("audit/records.ndjson")).unwrap_or_default()
    }

    pub async fn finish(mut self) {
        let _ = self.service.0.kill();
        let _ = self.service.0.wait();
        if let Some((db, schema)) = self.db {
            db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
                .await
                .unwrap();
        }
    }
}

async fn wait_for_bind(addr: SocketAddr, service: &mut Service) {
    for _ in 0..300 {
        assert!(
            service.0.try_wait().unwrap().is_none(),
            "service exited before listening"
        );
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("service did not bind")
}

async fn database(name: &str) -> (tokio_postgres::Client, String, url::Url) {
    assert!(matches!(name, "flow" | "documents" | "notifications"));
    let base = std::env::var("FLOW_DELIVERY_TEST_DATABASE_URL")
        .expect("supply a disposable loopback PostgreSQL database");
    let schema = format!("delivery_{name}_{}", Uuid::new_v4().simple());
    let mut url = url::Url::parse(&base).expect("a PostgreSQL URL");
    assert!(
        url.query().is_none(),
        "supply a local test URL without options"
    );
    url.query_pairs_mut()
        .append_pair("options", &format!("-csearch_path={schema}"));
    let config = registry_platform_postgres::loopback_postgres_connection(
        url.as_str()
            .parse()
            .expect("parse PostgreSQL configuration"),
        &registry_platform_config::resolve_database_host,
    )
    .expect("disposable loopback database");
    let (db, driver) = config
        .connect(tokio_postgres::NoTls)
        .await
        .expect("connect disposable database");
    tokio::spawn(async move {
        let _ = driver.await;
    });
    db.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();

    (db, schema, url)
}

pub async fn flow_database() -> (tokio_postgres::Client, String) {
    let (db, schema, _) = database("flow").await;
    db.batch_execute(registry_flow_delivery::handoff::MIGRATION)
        .await
        .unwrap();
    // The part of Flow's own ledger that the journal reads.
    db.batch_execute(
        "CREATE TABLE flow_effects (operation_key TEXT UNIQUE NOT NULL, request JSONB NOT NULL,
            occurrence_id text, recovery_until timestamptz)",
    )
    .await
    .unwrap();
    db.batch_execute(registry_flow_delivery::handoff::RETENTION)
        .await
        .unwrap();
    db.batch_execute(registry_flow_delivery::handoff::UPLOAD)
        .await
        .unwrap();
    (db, schema)
}
