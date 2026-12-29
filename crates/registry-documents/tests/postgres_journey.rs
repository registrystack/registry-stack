// SPDX-License-Identifier: Apache-2.0

//! The golden journey of first use under the starter's `citizen-delivery`
//! policy, end to end over a real socket: an office renders a letter with
//! the built `registry-document-generation` binary, reserves it with the
//! reported digest, and uploads it into a citizen's custody. The verifier
//! approves it. The citizen lists it and downloads it byte for byte. The
//! citizen names one recipient for that exact version until an expiry; the
//! recipient lists the grant and downloads the version; after the citizen
//! revokes it the recipient is refused; a second grant is refused once it
//! expires; and the cleanup sweep erases nothing the citizen still holds.
//!
//! The same journey holds four refusals with their exact problem codes: the
//! citizen can neither reserve nor upload under `citizen-delivery`, the
//! office is never released the bytes, the office cannot list the
//! citizen's grants, and the named recipient signed in under a recipient
//! profile the policy does not list is shown no grant and no bytes.
//!
//! The suite invokes the public Document Generation CLI specified by
//! `REGISTRY_DOCUMENT_GENERATION_BIN` without a crate dependency. Every
//! token is signed by the suite's test issuer, whose issuer, audience, and
//! key id are fixed and whose public key set the runtime reads as a static
//! secret, the IdP fixture every Document Store database suite uses.
//!
//! The database is named by `DOCUMENTS_TEST_DATABASE_URL`. The test
//! fails immediately when either variable is absent.

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use registry_documents::runtime::prepare_with_verifier;
use registry_documents_core::ProblemCode;
use support::{
    reservation_body, sha256, token, Api, Deployment, FakeVerifier, Principal, APP, APPROVE,
    CITIZEN, DATABASE_STORAGE, DISABLED_VERIFIER, READER, STAFF, STRANGER,
};

const PDF: &str = "application/pdf";
const ISSUED_AT: &str = "2026-01-01T00:00:00Z";

fn render_binary() -> PathBuf {
    let path = PathBuf::from(std::env::var_os("REGISTRY_DOCUMENT_GENERATION_BIN").expect(
        "REGISTRY_DOCUMENT_GENERATION_BIN names a built registry-document-generation binary \
         (cargo build --locked -p registry-document-generation)",
    ));
    assert!(
        path.is_file(),
        "REGISTRY_DOCUMENT_GENERATION_BIN is not a file: {}",
        path.display()
    );
    path
}

fn run(command: &mut Command) -> Vec<u8> {
    let output = command
        .output()
        .expect("registry-document-generation starts");
    // With `--format json` the problem document is written to stdout.
    assert!(
        output.status.success(),
        "registry-document-generation failed: {}{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    output.stdout
}

/// Scaffold the Document Generation starter bundle under `root`, then render
/// the letter at a fixed issuance time. Return the PDF bytes and their
/// reported `sha256:<hex>` digest.
fn render(binary: &Path, root: &Path) -> (Vec<u8>, String) {
    let bundle = root.join("bundle");
    let out = root.join("letter.pdf");
    run(Command::new(binary).arg("init").arg(&bundle));
    let report = run(Command::new(binary)
        .arg("compile")
        .arg("--bundle")
        .arg(&bundle)
        .args(["--type", "letter", "--issued-at", ISSUED_AT])
        .args(["--format", "json"])
        .arg("--data")
        .arg(bundle.join("fixtures/data.json"))
        .arg("--output")
        .arg(&out));
    let report: serde_json::Value = serde_json::from_slice(&report).expect("a JSON report");
    let digest = report["pdfDigest"]
        .as_str()
        .expect("a reported PDF digest")
        .to_owned();
    let bytes = std::fs::read(&out).expect("the rendered PDF");
    assert!(
        bytes.starts_with(b"%PDF-"),
        "Registry Document Generation wrote a PDF"
    );
    (bytes, digest)
}

async fn json(response: reqwest::Response) -> (u16, serde_json::Value) {
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap();
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| panic!("a JSON body: {}", String::from_utf8_lossy(&body)));
    (status, value)
}

/// Assert `response` is exactly the problem `code` names.
async fn refused(response: reqwest::Response, code: ProblemCode) {
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json",
        "{code:?}"
    );
    let (status, problem) = json(response).await;
    assert_eq!(status, code.http_status(), "{code:?}: {problem}");
    assert_eq!(problem["code"], code.code(), "{problem}");
}

/// The person [`READER`] is, signed in under the `staff` recipient profile,
/// which `citizen-delivery` does not list as a recipient.
const READER_AS_STAFF: Principal = Principal {
    subject: READER.subject,
    ..STAFF
};

/// One caller of the served runtime over its socket.
struct Client {
    http: reqwest::Client,
    base: url::Url,
}

impl Client {
    fn url(&self, path: &str) -> url::Url {
        self.base.join(path).unwrap()
    }

    async fn get(&self, principal: Principal, path: &str) -> reqwest::Response {
        self.http
            .get(self.url(path))
            .bearer_auth(token(principal))
            .send()
            .await
            .unwrap()
    }

    async fn grant(
        &self,
        principal: Principal,
        key: &str,
        document: &str,
        version: &str,
    ) -> reqwest::Response {
        self.http
            .post(self.url(&format!("documents/{document}/grants")))
            .bearer_auth(token(principal))
            .header("idempotency-key", key)
            .json(&serde_json::json!({
                "versionId": version,
                "grantee": {"subject": READER.subject, "kind": "human"},
                "expiryHours": 1,
            }))
            .send()
            .await
            .unwrap()
    }

    /// The ids of the grants that name `principal`.
    async fn received(&self, principal: Principal) -> Vec<String> {
        let (status, page) = json(self.get(principal, "document-grants").await).await;
        assert_eq!(status, 200, "{page}");
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Download `document`'s `version` as `principal` and return its bytes.
    async fn download(&self, principal: Principal, document: &str, version: &str) -> Vec<u8> {
        let response = self
            .get(
                principal,
                &format!("documents/{document}/versions/{version}/content"),
            )
            .await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.headers()["content-type"], PDF);
        response.bytes().await.unwrap().to_vec()
    }

    async fn refused_download(
        &self,
        principal: Principal,
        document: &str,
        version: &str,
        code: ProblemCode,
    ) {
        refused(
            self.get(
                principal,
                &format!("documents/{document}/versions/{version}/content"),
            )
            .await,
            code,
        )
        .await;
    }
}

#[tokio::test]
async fn a_rendered_document_reaches_a_named_recipient_and_outlives_its_share() {
    let binary = render_binary();
    let deployment = Deployment::new(DATABASE_STORAGE, DISABLED_VERIFIER).await;
    deployment.migrate().await;
    let (content, digest) = render(&binary, deployment.path());
    assert_eq!(
        digest,
        sha256(&content),
        "Registry Document Generation reported its bytes"
    );

    let verifier = FakeVerifier::new("journey-binding", APPROVE);
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares");
    let base = url::Url::parse(&format!("http://{}/v1/", prepared.local_addr().unwrap())).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(prepared.serve_until(async {
        let _ = stopped.await;
    }));
    let client = Client {
        http: registry_platform_httputil::reqwest_client(),
        base,
    };
    let http = &client.http;
    let reservation = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &digest,
        content.len() as u64,
        PDF,
    );

    // Under citizen-delivery only the office places a document: the person
    // cannot reserve one, even into their own custody.
    refused(
        http.post(client.url("documents"))
            .bearer_auth(token(CITIZEN))
            .header("idempotency-key", "journey-citizen-reservation")
            .json(&reservation)
            .send()
            .await
            .unwrap(),
        ProblemCode::CustodyNotPermitted,
    )
    .await;

    // The office reserves the rendered letter for the citizen under the
    // digest Registry Document Generation reported.
    let (status, reserved) = json(
        http.post(client.url("documents"))
            .bearer_auth(token(APP))
            .header("idempotency-key", "journey-reservation")
            .json(&reservation)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, 201, "{reserved}");
    let document = reserved["document"]["id"].as_str().unwrap().to_owned();
    let version = reserved["document"]["version"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(reserved["document"]["version"]["expectedDigest"], digest);
    let upload = client.url(reserved["uploadPath"].as_str().unwrap());

    // The person cannot upload into the office's reservation either: an
    // upload another principal reserved answers as one that does not exist.
    refused(
        http.put(upload.clone())
            .bearer_auth(token(CITIZEN))
            .header("content-type", PDF)
            .body(content.clone())
            .send()
            .await
            .unwrap(),
        ProblemCode::ResourceNotFound,
    )
    .await;

    // Bytes other than the rendered ones are refused and nothing is kept.
    let mut altered = content.clone();
    *altered.last_mut().unwrap() ^= 1;
    refused(
        http.put(upload.clone())
            .bearer_auth(token(APP))
            .header("content-type", PDF)
            .body(altered)
            .send()
            .await
            .unwrap(),
        ProblemCode::UploadDigestMismatch,
    )
    .await;
    let (status, uploaded) = json(
        http.put(upload)
            .bearer_auth(token(APP))
            .header("content-type", PDF)
            .body(content.clone())
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200, "{uploaded}");

    // The served verification worker approves it; the citizen holds it.
    let mut ready = false;
    for _ in 0..600 {
        let (status, view) =
            json(client.get(CITIZEN, &format!("documents/{document}")).await).await;
        assert_eq!(status, 200, "{view}");
        if view["version"]["status"] == "ready" {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the served verifier approved the rendered letter");
    assert_eq!(verifier.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // The citizen finds the letter in their documents and downloads exactly
    // the rendered bytes.
    let (status, listed) = json(client.get(CITIZEN, "documents").await).await;
    assert_eq!(status, 200, "{listed}");
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{listed}");
    assert_eq!(items[0]["id"], document);
    assert_eq!(items[0]["version"]["id"], version);
    assert_eq!(items[0]["version"]["status"], "ready");
    assert_eq!(items[0]["custodian"]["subject"], CITIZEN.subject);
    let held = client.download(CITIZEN, &document, &version).await;
    assert_eq!(sha256(&held), digest);
    assert_eq!(held, content);

    // The office placed the letter but is never released its bytes.
    client
        .refused_download(APP, &document, &version, ProblemCode::ProfileNotAuthorized)
        .await;

    // The citizen names one recipient for this exact version until an
    // expiry an hour away.
    let (status, shared) = json(
        client
            .grant(CITIZEN, "journey-share", &document, &version)
            .await,
    )
    .await;
    assert_eq!(status, 201, "{shared}");
    let shared = shared["id"].as_str().unwrap().to_owned();

    // The office never learns whom the citizen shared with.
    refused(
        client
            .get(APP, &format!("documents/{document}/grants"))
            .await,
        ProblemCode::ProfileNotAuthorized,
    )
    .await;

    // The recipient finds the grant and downloads exactly the rendered bytes.
    let (status, naming) = json(client.get(READER, "document-grants").await).await;
    assert_eq!(status, 200, "{naming}");
    assert_eq!(naming["items"].as_array().unwrap().len(), 1);
    assert_eq!(naming["items"][0]["id"], shared);
    assert_eq!(naming["items"][0]["versionId"], version);
    let bytes = client.download(READER, &document, &version).await;
    assert_eq!(sha256(&bytes), digest);
    assert_eq!(bytes, content);

    // A recipient-profile holder the grant does not name gets nothing.
    client
        .refused_download(STRANGER, &document, &version, ProblemCode::ResourceNotFound)
        .await;
    // Nor does the named person signed in under a recipient profile the
    // policy does not list: the grant is not listed and the bytes are not
    // found.
    assert!(client.received(READER_AS_STAFF).await.is_empty());
    client
        .refused_download(
            READER_AS_STAFF,
            &document,
            &version,
            ProblemCode::ResourceNotFound,
        )
        .await;

    // The citizen revokes the share: the recipient is refused at once.
    let revoked = http
        .delete(client.url(&format!("document-grants/{shared}")))
        .bearer_auth(token(CITIZEN))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), reqwest::StatusCode::OK);
    client
        .refused_download(READER, &document, &version, ProblemCode::ResourceNotFound)
        .await;
    assert!(client.received(READER).await.is_empty());

    // A second share releases the version again until it runs out.
    let (status, second) = json(
        client
            .grant(CITIZEN, "journey-second-share", &document, &version)
            .await,
    )
    .await;
    assert_eq!(status, 201, "{second}");
    let second = second["id"].as_str().unwrap().to_owned();
    assert_eq!(client.received(READER).await, std::slice::from_ref(&second));
    assert_eq!(client.download(READER, &document, &version).await, content);
    // There is no clock seam: expiry is `expires_at > now()` evaluated at
    // read time, so the suite moves the grant's issue and expiry into the
    // past, as an hour passing would, and the serving runtime sees it on
    // the next request.
    deployment
        .execute(&format!(
            "UPDATE documents_grants
                SET issued_at = now() - interval '2 hours',
                    expires_at = now() - interval '1 hour'
              WHERE grant_id = '{second}'"
        ))
        .await;
    client
        .refused_download(READER, &document, &version, ProblemCode::ResourceNotFound)
        .await;
    refused(
        client.get(READER, &format!("documents/{document}")).await,
        ProblemCode::ResourceNotFound,
    )
    .await;
    assert!(client.received(READER).await.is_empty());

    stop.send(()).unwrap();
    server.await.unwrap().unwrap();

    // The sweep erases nothing the citizen still holds; both grants stay on
    // record, one revoked and one expired.
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares again");
    let api = Api::new(&prepared);
    prepared.sweep_due().await;
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 1, "the citizen's bytes are kept");
    let view = api.read(CITIZEN, &document).await;
    assert_eq!(view.status, 200);
    assert_eq!(view.json()["version"]["status"], "ready");
    let kept = api.download(CITIZEN, &document, &version).await;
    assert_eq!(kept.status, 200);
    assert_eq!(kept.body, content);
    let grants = api
        .get(CITIZEN, &format!("/v1/documents/{document}/grants"))
        .await;
    assert_eq!(
        grants.status,
        200,
        "{}",
        String::from_utf8_lossy(&grants.body)
    );
    let grants = grants.json();
    let states: std::collections::BTreeMap<&str, &str> = grants["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["id"].as_str().unwrap(),
                item["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        states,
        std::collections::BTreeMap::from([
            (shared.as_str(), "revoked"),
            (second.as_str(), "expired"),
        ])
    );
}
