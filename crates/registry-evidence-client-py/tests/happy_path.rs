//! Live round trip through the real Python-facing surface.
//!
//! Every call here goes through genuine PyO3 dispatch: a `PyModule` is built
//! directly from this crate's own `#[pymodule]` entry point (the same
//! registration a real `import registry_evidence_client` performs), then
//! every object is built and driven with `getattr`/`call1`/`call_method1`,
//! exactly as a Python caller would. Nothing here reaches into a pyclass's
//! Rust fields directly, and `pyo3::append_to_inittab!` is deliberately not
//! used: its own doc comment asks callers to leave the `auto-initialize`
//! feature off, which this crate's `[dev-dependencies]` already turns on for
//! the panic-boundary unit test in `src/lib.rs`. Building the module directly
//! exercises the same `#[pyclass]`/`#[pymethods]` marshaling without needing
//! that sequencing at all.
//!
//! `prepare()` mints a fresh nonce on every call with no injection seam, so
//! the stub deployment can only sign its answer once the live nonce is
//! known: every test here calls `prepare` first (synchronous, no network),
//! reads the resulting nonce back through the real `request_nonce` getter,
//! signs a matching response, and only then mounts it on the stub. This
//! mirrors `crates/registry-evidence-client-node/__test__/happy-path.test.js`,
//! which does the same thing for the Node binding.
//!
//! The client's own internal tokio runtime is a second, independent
//! `tokio::runtime::Runtime` the pyclass builds and blocks on for every
//! network call (see `EvidenceClient::new` in `src/lib.rs`). Blocking on it
//! while already inside another runtime's `block_on` frame on the same
//! thread panics ("Cannot start a runtime from within a runtime"), so every
//! test here drives the stub server's own async setup (starting the server,
//! mounting a responder) through a `block_on` call that always returns
//! before any Python method call happens. By the time `EvidenceClient::send`
//! builds and blocks on its own runtime, this thread is not inside anyone
//! else's `block_on` frame.

use std::{fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use evidence_client_sdk::{
    AssertionChannel, AssuranceProfile, ChannelKind, Evidence, EvidenceObjectType, JwksDocument,
    PresentedCredential, PublicValue, SubjectBinding, SubjectBindingMode, SubjectLinkMode,
    SupportedValue,
};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    elliptic_curve::Generate as _,
};
use pyo3::prelude::*;
use registry_evidence_verifier::{
    EVIDENCE_JWS_CTY, EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_JWS_TYP, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
    EVIDENCE_REQUEST_BATCH_SCHEMA_V1, EVIDENCE_SCHEMA_V1,
};
use registry_platform_crypto::PublicJwk;
use wiremock::{
    matchers::{method, path as path_matcher},
    Mock, MockServer, ResponseTemplate,
};

/// The instant the golden fixture is signed for, restated from
/// `tests/golden_fixture.rs` rather than shared with it: every file under
/// `tests/` compiles as its own crate.
const FIXTURE_ISSUED_AT: &str = "2026-08-01T00:00:00Z";
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

/// The specification every send/verify test in this file prepares against,
/// as the plain Python-facing (snake_case) shape `spec_from_json` expects.
/// `subject_expectations` is `"accept_first_use"`, so verification pins
/// whatever binding the response asserts rather than checking it against a
/// value chosen ahead of time.
fn request_spec_json() -> serde_json::Value {
    serde_json::json!({
        "response_format": "signed-jws",
        "requirement": "urn:example:requirement:v1",
        "purpose": "example-purpose",
        "audience": "urn:example:audience",
        "evidence_type": "urn:example:evidence-type:v1",
        "issued_by": "urn:example:issuer",
        "provided_by": "urn:example:provider",
        "configuration_revision": format!("sha256:{}", "0".repeat(64)),
        "expected_assurance_profile": "local",
        "subjects": [
            { "role": "subject", "lookup": "national-id" }
        ],
        "expected_outputs": [
            { "handle": "status-holds", "concept": "urn:example:concept:status-holds", "required": true, "form": {"type": "boolean"} }
        ],
        "maximum_assertion_lifetime_seconds": 300,
        "clock_skew_seconds": 60,
        "subject_expectations": "accept_first_use",
    })
}

fn request_batch_spec_json() -> serde_json::Value {
    let singular = request_spec_json();
    serde_json::json!({
        "requirement": singular["requirement"],
        "purpose": singular["purpose"],
        "audience": singular["audience"],
        "evidence_type": singular["evidence_type"],
        "issued_by": singular["issued_by"],
        "provided_by": singular["provided_by"],
        "configuration_revision": singular["configuration_revision"],
        "expected_assurance_profile": singular["expected_assurance_profile"],
        "expected_outputs": singular["expected_outputs"],
        "maximum_assertion_lifetime_seconds": singular["maximum_assertion_lifetime_seconds"],
        "clock_skew_seconds": singular["clock_skew_seconds"],
        "items": [
            {
                "subjects": singular["subjects"],
                "subject_expectations": "accept_first_use"
            },
            {
                "subjects": singular["subjects"],
                "subject_expectations": "accept_first_use"
            }
        ]
    })
}

/// A fresh P-256 key, generated and discarded within one test. Distinct
/// from the golden fixture's committed key: these tests need to sign a
/// response for a nonce that does not exist until `prepare()` runs, so they
/// cannot use a response signed ahead of time.
fn fresh_signing_key() -> SigningKey {
    SigningKey::generate()
}

fn public_jwk(signing_key: &SigningKey) -> PublicJwk {
    let point = signing_key.verifying_key().to_sec1_point(false);
    let mut key = PublicJwk {
        kty: "EC".to_owned(),
        kid: None,
        alg: Some("ES256".to_owned()),
        crv: Some("P-256".to_owned()),
        x: point.x().map(|value| URL_SAFE_NO_PAD.encode(value)),
        y: point.y().map(|value| URL_SAFE_NO_PAD.encode(value)),
        n: None,
        e: None,
    };
    key.kid = Some(key.jkt().expect("the thumbprint computes"));
    key
}

fn trusted_jwks_json(signing_key: &SigningKey) -> serde_json::Value {
    let jwks = JwksDocument {
        keys: vec![
            serde_json::to_value(public_jwk(signing_key)).expect("the public key serializes")
        ],
    };
    serde_json::to_value(jwks).expect("the key set serializes")
}

/// Build the `Evidence` payload matching [`request_spec_json`], for the
/// given live nonce and subject binding.
fn evidence_for(request_nonce: &str, subject_binding: &str) -> Evidence {
    let issued_at = Utc::now();
    let valid_until = issued_at + ChronoDuration::seconds(120);
    Evidence {
        schema: EVIDENCE_SCHEMA_V1.to_owned(),
        assurance_profile: AssuranceProfile::Local,
        subject_binding: SubjectBindingMode::AudienceScoped,
        channel: ChannelKind::Source,
        presented_credential: None,
        request_nonce: Some(request_nonce.to_owned()),
        id: "urn:example:evidence:python-live".to_owned(),
        evidence_type_name: EvidenceObjectType::Evidence,
        supports_requirement: "urn:example:requirement:v1".to_owned(),
        is_conformant_to: "urn:example:evidence-type:v1".to_owned(),
        issued_by: "urn:example:issuer".to_owned(),
        provided_by: "urn:example:provider".to_owned(),
        issued_at: issued_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        observed_at: issued_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        valid_until: valid_until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        purpose: "example-purpose".to_owned(),
        audience: Some("urn:example:audience".to_owned()),
        configuration_revision: format!("sha256:{}", "0".repeat(64)),
        subjects: vec![SubjectBinding {
            role: "subject".to_owned(),
            binding: subject_binding.to_owned(),
        }],
        supported_values: vec![SupportedValue {
            provides_value_for: "urn:example:concept:status-holds".to_owned(),
            value: PublicValue::Boolean(true),
        }],
    }
}

/// The same assertion, stated as obtained from a credential a holder
/// presented, issued a day before the observation.
fn holder_presented_evidence_for(request_nonce: &str, subject_binding: &str) -> Evidence {
    let evidence = evidence_for(request_nonce, subject_binding);
    let observed_at: DateTime<Utc> = evidence.observed_at.parse().expect("the instant parses");
    let (channel, presented_credential) = AssertionChannel::HolderPresented(
        PresentedCredential::new(
            "national-id",
            "https://issuer.example",
            "https://credentials.example/identity",
            observed_at - ChronoDuration::days(1),
            SubjectLinkMode::AttributeMatch,
        )
        .expect("the credential members are in contract"),
    )
    .into_members();
    Evidence {
        channel,
        presented_credential,
        ..evidence
    }
}

#[derive(serde::Serialize)]
struct ProtectedHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
    cty: &'static str,
}

#[derive(serde::Serialize)]
struct FlattenedJwsBody {
    protected: String,
    payload: String,
    signature: String,
}

/// Sign synchronously with the raw key, unlike the golden fixture's own
/// signer: mounting has to happen after `prepare()` names a nonce, and by
/// then this test is past the one async setup step it allows itself (see the
/// module doc comment), so the signature is computed with `p256`
/// directly rather than through the async `SigningProvider` trait.
fn sign(evidence: &Evidence, signing_key: &SigningKey) -> Vec<u8> {
    let payload = serde_json::to_vec(evidence).expect("evidence serializes");
    let key_id = public_jwk(signing_key)
        .kid
        .expect("the key identifier is derived");
    let protected = serde_json::to_vec(&ProtectedHeader {
        alg: "ES256",
        kid: &key_id,
        typ: EVIDENCE_JWS_TYP,
        cty: EVIDENCE_JWS_CTY,
    })
    .expect("protected header serializes");

    let protected = URL_SAFE_NO_PAD.encode(protected);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{protected}.{payload}");
    let signature: Signature = signing_key.sign(signing_input.as_bytes());

    serde_json::to_vec(&FlattenedJwsBody {
        protected,
        payload,
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    })
    .expect("the flattened JWS serializes")
}

/// Parse `value` into a genuine Python object via the stdlib `json` module,
/// the same as a real caller loading a specification or a key set from a
/// file would. Kept independent of this crate's own `convert::json_to_python`
/// helper on purpose: that function lives in a private module, unreachable
/// from an integration test, and a real caller has no access to it either.
fn python_json<'py>(py: Python<'py>, value: &serde_json::Value) -> Bound<'py, PyAny> {
    let text = serde_json::to_string(value).expect("the value serializes");
    py.import("json")
        .expect("the json module is available")
        .call_method1("loads", (text,))
        .expect("the value parses back")
}

/// Build the extension module directly from its own `#[pymodule]` entry
/// point, the same registration a real `import registry_evidence_client`
/// performs. See the module doc comment for why this is used instead of
/// `pyo3::append_to_inittab!` plus an embedded interpreter.
fn evidence_client_module(py: Python<'_>) -> Bound<'_, PyModule> {
    let module = PyModule::new(py, "registry_evidence_client").expect("the module object builds");
    registry_evidence_client::registry_evidence_client(&module)
        .expect("the module registers its classes and exceptions");
    module
}

/// Because `auto-initialize` links this binary against libpython, it has to
/// find that library at process startup, before any test below runs. Without
/// the rpath `build.rs` records for the embedding build, that lookup falls to
/// `DYLD_LIBRARY_PATH`/`LD_LIBRARY_PATH`, and the whole binary aborts under a
/// `mise`-, `pyenv`- or virtualenv-managed interpreter: not as a failing test,
/// but as a dynamic-linker error that also stops `cargo test --workspace` at
/// this crate and skips every suite ordered after it. Re-running this same
/// binary with those variables cleared asserts the startup path stands on its
/// own. Unix only: rpath has no Windows equivalent, where the loader searches
/// `PATH` instead.
#[cfg(unix)]
#[test]
fn the_binary_starts_without_a_library_path_variable() {
    let binary = std::env::current_exe().expect("the running test binary has a path");
    // `--list` starts the process, and the interpreter with it, without
    // running any test a second time.
    let started = std::process::Command::new(&binary)
        .arg("--list")
        .env_remove("DYLD_LIBRARY_PATH")
        .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .expect("the test binary can be re-executed");
    assert!(
        started.status.success(),
        "{} did not start without a library path variable: {}{}",
        binary.display(),
        String::from_utf8_lossy(&started.stderr),
        String::from_utf8_lossy(&started.stdout),
    );
}

#[test]
fn round_trip_through_send_and_verify() {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let subject_binding = format!("urn:evidence:subject:v1_{}", "A".repeat(43));

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");

        let prepared = client
            .call_method1("prepare", (python_json(py, &request_spec_json()),))
            .expect("the specification is accepted");
        let nonce: String = prepared
            .getattr("request_nonce")
            .expect("the nonce getter exists")
            .extract()
            .expect("the nonce is a string");

        let body = sign(&evidence_for(&nonce, &subject_binding), &signing_key);
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_JWS_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server),
        );

        let response = client
            .call_method1("send", (&prepared,))
            .expect("the stub answers the one send this request allows");
        let verified = client
            .call_method1("verify", (&prepared, &response))
            .expect("the response verifies");

        let verified_evidence = verified.getattr("evidence").expect("evidence is exposed");
        let verified_nonce: String = verified_evidence
            .get_item("requestNonce")
            .expect("requestNonce is present")
            .extract()
            .expect("requestNonce is a string");
        assert_eq!(verified_nonce, nonce);

        let trace_id: Option<String> = verified
            .getattr("trace_id")
            .expect("trace_id is exposed")
            .extract()
            .expect("trace_id is a string or None");
        assert_eq!(trace_id.as_deref(), Some(TRACE_ID));

        let pinned = verified
            .getattr("pinned_subject_expectations")
            .expect("pinned_subject_expectations is exposed");
        assert_eq!(pinned.len().expect("it supports len()"), 1);
        let first = pinned.get_item(0).expect("one entry exists");
        let role: String = first.get_item("role").unwrap().extract().unwrap();
        let binding: String = first.get_item("binding").unwrap().extract().unwrap();
        assert_eq!(role, "subject");
        assert_eq!(binding, subject_binding);
    });
}

#[test]
fn request_and_verify_performs_the_same_round_trip() {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let subject_binding = format!("urn:evidence:subject:v1_{}", "B".repeat(43));

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");

        let prepared = client
            .call_method1("prepare", (python_json(py, &request_spec_json()),))
            .expect("the specification is accepted");
        let nonce: String = prepared
            .getattr("request_nonce")
            .expect("the nonce getter exists")
            .extract()
            .expect("the nonce is a string");

        let body = sign(&evidence_for(&nonce, &subject_binding), &signing_key);
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_JWS_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server),
        );

        let verified = client
            .call_method1("request_and_verify", (&prepared,))
            .expect("the one-call round trip succeeds");

        let verified_evidence = verified.getattr("evidence").expect("evidence is exposed");
        let verified_nonce: String = verified_evidence
            .get_item("requestNonce")
            .expect("requestNonce is present")
            .extract()
            .expect("requestNonce is a string");
        assert_eq!(verified_nonce, nonce);
        let trace_id: Option<String> = verified
            .getattr("trace_id")
            .expect("trace_id is exposed")
            .extract()
            .expect("trace_id is a string or None");
        assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
    });
}

#[test]
fn a_live_two_item_batch_returns_mixed_ordered_results() {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let subject_binding = format!("urn:evidence:subject:v1_{}", "D".repeat(43));

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");

        let prepared = client
            .call_method1(
                "prepare_batch",
                (python_json(py, &request_batch_spec_json()),),
            )
            .expect("the batch specification is accepted");
        let nonces: Vec<String> = prepared
            .getattr("request_nonces")
            .expect("the nonces are exposed")
            .extract()
            .expect("the nonces are strings");
        assert_eq!(nonces.len(), 2);

        let available: serde_json::Value = serde_json::from_slice(&sign(
            &evidence_for(&nonces[0], &subject_binding),
            &signing_key,
        ))
        .expect("the signed JWS is JSON");
        let body = serde_json::to_vec(&serde_json::json!({
            "schema": EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
            "type": "EvidenceRequestBatchResponse",
            "items": [
                {"result": "evidence", "evidence": available},
                {"result": "evidence-not-available"}
            ]
        }))
        .expect("the request-batch envelope serializes");
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence/batch"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server),
        );

        let verified = client
            .call_method1("request_and_verify_batch", (&prepared,))
            .expect("the complete mixed batch verifies");
        let trace_id: Option<String> = verified
            .getattr("trace_id")
            .expect("trace_id is exposed")
            .extract()
            .expect("trace_id is a string or None");
        assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
        let items = verified.getattr("items").expect("items are exposed");
        assert_eq!(items.len().expect("items has a length"), 2);

        let first = items.get_item(0).expect("the first item exists");
        let first_status: String = first
            .get_item("status")
            .expect("the first status exists")
            .extract()
            .expect("the first status is a string");
        assert_eq!(first_status, "available");
        let first_verified = first
            .get_item("verified")
            .expect("the available item carries verified evidence");
        let first_evidence = first_verified
            .getattr("evidence")
            .expect("the verified evidence is exposed");
        let verified_nonce: String = first_evidence
            .get_item("requestNonce")
            .expect("the nonce is present")
            .extract()
            .expect("the nonce is a string");
        assert_eq!(verified_nonce, nonces[0]);

        let second = items.get_item(1).expect("the second item exists");
        let second_status: String = second
            .get_item("status")
            .expect("the second status exists")
            .extract()
            .expect("the second status is a string");
        assert_eq!(second_status, "not_available");
        assert!(second.get_item("verified").is_err());
    });
}

#[test]
fn a_second_send_is_refused_without_reaching_the_deployment() {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let subject_binding = format!("urn:evidence:subject:v1_{}", "C".repeat(43));

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");

        let prepared = client
            .call_method1("prepare", (python_json(py, &request_spec_json()),))
            .expect("the specification is accepted");
        let nonce: String = prepared
            .getattr("request_nonce")
            .expect("the nonce getter exists")
            .extract()
            .expect("the nonce is a string");

        let body = sign(&evidence_for(&nonce, &subject_binding), &signing_key);
        // `.expect(1)`: if the second, rejected `send` below reached the
        // network after all, the stub would see a second request and the
        // mock's own cardinality check would fail when `server` drops.
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_JWS_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server),
        );

        client
            .call_method1("send", (&prepared,))
            .expect("the first send happens");

        let error = client
            .call_method1("send", (&prepared,))
            .expect_err("a second send with the same prepared request is refused locally");
        let kind: String = error
            .value(py)
            .getattr("kind")
            .expect("the exception carries a kind")
            .extract()
            .expect("kind is a string");
        assert_eq!(kind, "configuration");
    });
}

/// The companion negative case for the golden fixture: signed with a fixed,
/// canonical nonce, so checking it against a freshly prepared request (whose
/// nonce is different on every run) has to fail verification, not just
/// happen to succeed by construction.
///
/// Verified through `verify_as_of` at an instant inside the fixture's own
/// validity window, so the nonce mismatch stays the reason it fails. Against
/// the wall clock, the fixture would eventually expire and this case would go
/// on passing for a reason it was never written to prove.
#[test]
fn a_stale_fixture_response_fails_verification_against_a_live_prepared_request() {
    let fixtures_dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"));
    let trusted_jwks: serde_json::Value = serde_json::from_slice(
        &fs::read(fixtures_dir.join("jwks.json")).expect("the JWKS fixture exists"),
    )
    .expect("the JWKS fixture parses");
    let stale_response_body =
        fs::read(fixtures_dir.join("response.jws.json")).expect("the response fixture exists");

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();
    runtime.block_on(
        Mock::given(method("POST"))
            .and(path_matcher("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("traceparent", TRACEPARENT)
                    .set_body_raw(stale_response_body, EVIDENCE_JWS_MEDIA_TYPE),
            )
            .expect(1)
            .mount(&server),
    );

    // Mirrors the golden fixture's own policy document (see
    // `tests/golden_fixture.rs`) in every field except the nonce, which
    // `prepare()` mints fresh below: the fixture's response was signed for
    // its own canonical, fixed nonce, never this one.
    let spec_json = serde_json::json!({
        "response_format": "signed-jws",
        "requirement": "urn:example:requirement:v1",
        "purpose": "example-purpose",
        "audience": "urn:example:audience",
        "evidence_type": "urn:example:evidence-type:v1",
        "issued_by": "urn:example:issuer",
        "provided_by": "urn:example:provider",
        "configuration_revision": format!("sha256:{}", "0".repeat(64)),
        "expected_assurance_profile": "local",
        "subjects": [
            { "role": "subject", "lookup": "national-id" }
        ],
        "expected_outputs": [
            { "handle": "status-holds", "concept": "urn:example:concept:status-holds", "required": true, "form": {"type": "boolean"} }
        ],
        "maximum_assertion_lifetime_seconds": 30 * 24 * 60 * 60_i64,
        "clock_skew_seconds": 30,
        "subject_expectations": "accept_first_use",
    });

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");

        let prepared = client
            .call_method1("prepare", (python_json(py, &spec_json),))
            .expect("the specification is accepted");
        let response = client
            .call_method1("send", (&prepared,))
            .expect("the stub answers, with its stale fixture body");

        let as_of = FIXTURE_ISSUED_AT
            .parse::<DateTime<Utc>>()
            .expect("the fixture instant parses")
            + ChronoDuration::days(1);
        let error = client
            .call_method1(
                "verify_as_of",
                (&prepared, &response, as_of.timestamp() as f64),
            )
            .expect_err("a response signed for a different nonce fails verification");
        let kind: String = error
            .value(py)
            .getattr("kind")
            .expect("the exception carries a kind")
            .extract()
            .expect("kind is a string");
        assert_eq!(kind, "verification");
        let code: String = error
            .value(py)
            .getattr("code")
            .expect("the exception carries a code")
            .extract()
            .expect("code is a string");
        // The one generic class every failed policy comparison reports, the
        // expected nonce included. `time` here would mean the fixture expired
        // instead, which is the outcome the pinned instant rules out.
        assert_eq!(code, "policy");
    });
}

/// Prepare `spec_json`, answer it with a signed holder-presented assertion,
/// and return the outcome of `verify`.
fn verify_a_holder_presented_answer<R>(
    spec_json: &serde_json::Value,
    inspect: impl FnOnce(Python<'_>, PyResult<Bound<'_, PyAny>>) -> R,
) -> R {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let subject_binding = format!("urn:evidence:subject:v1_{}", "A".repeat(43));

    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let client_class = module.getattr("EvidenceClient").expect("the class exists");
        let client = client_class
            .call1((
                base_url.as_str(),
                python_json(py, &trusted_jwks),
                Vec::<String>::new(),
                "test-token",
            ))
            .expect("the client is constructed");
        let prepared = client
            .call_method1("prepare", (python_json(py, spec_json),))
            .expect("the specification is accepted");
        let nonce: String = prepared
            .getattr("request_nonce")
            .expect("the nonce getter exists")
            .extract()
            .expect("the nonce is a string");

        let body = sign(
            &holder_presented_evidence_for(&nonce, &subject_binding),
            &signing_key,
        );
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_JWS_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server),
        );
        let response = client
            .call_method1("send", (&prepared,))
            .expect("the stub answers the one send this request allows");
        inspect(py, client.call_method1("verify", (&prepared, &response)))
    })
}

#[test]
fn the_default_policy_refuses_a_holder_presented_assertion() {
    verify_a_holder_presented_answer(&request_spec_json(), |py, outcome| {
        let error = outcome.expect_err("source is the only channel accepted by default");
        let kind: String = error
            .value(py)
            .getattr("kind")
            .expect("the exception carries a kind")
            .extract()
            .expect("kind is a string");
        assert_eq!(kind, "verification");
    });
}

#[test]
fn a_policy_accepting_holder_presented_exposes_the_presented_credential() {
    let mut spec_json = request_spec_json();
    spec_json["accepted_channels"] = serde_json::json!(["source", "holder-presented"]);
    spec_json["maximum_credential_age_seconds"] = serde_json::json!(7 * 24 * 60 * 60);
    verify_a_holder_presented_answer(&spec_json, |_py, outcome| {
        let verified = outcome.expect("the accepted channel verifies");
        let evidence = verified.getattr("evidence").expect("evidence is exposed");
        let channel: String = evidence
            .get_item("channel")
            .expect("channel is present")
            .extract()
            .expect("channel is a string");
        assert_eq!(channel, "holder-presented");
        let credential = evidence
            .get_item("presentedCredential")
            .expect("presentedCredential is present");
        let trust_entry: String = credential
            .get_item("trustEntry")
            .unwrap()
            .extract()
            .unwrap();
        let subject_link: String = credential
            .get_item("subjectLink")
            .unwrap()
            .extract()
            .unwrap();
        assert_eq!(trust_entry, "national-id");
        assert_eq!(subject_link, "attribute-match");
    });
}

#[test]
fn a_credential_older_than_the_maximum_credential_age_is_refused() {
    let mut spec_json = request_spec_json();
    spec_json["accepted_channels"] = serde_json::json!(["holder-presented"]);
    // The credential was issued a day before the observation.
    spec_json["maximum_credential_age_seconds"] = serde_json::json!(60 * 60);
    verify_a_holder_presented_answer(&spec_json, |py, outcome| {
        let error = outcome.expect_err("the credential is older than the policy allows");
        let kind: String = error
            .value(py)
            .getattr("kind")
            .expect("the exception carries a kind")
            .extract()
            .expect("kind is a string");
        assert_eq!(kind, "verification");
    });
}

/// A loopback HTTPS origin with nothing listening on it: the status list the
/// credential names is refused at connection, so its status is unavailable.
const CLOSED_PROVIDER: &str = "https://127.0.0.1:1";

/// The one disclosure the status-bearing credential carries, with a fixed
/// salt so its SHA-256 digest can be stated here: this crate has no SHA-256
/// among its dependencies, and the test asserts the encoding it signs over.
const STATUS_HOLDS_SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";
const STATUS_HOLDS_DISCLOSURE: &str =
    "WyJjMkZzZEhOaGJIUnpZV3gwYzJGc2RBIiwidXJuOmV4YW1wbGU6Y29uY2VwdDpzdGF0dXMtaG9sZHMiLHRydWVd";
const STATUS_HOLDS_DIGEST: &str = "Sm-AW9ucJVqrXS3MP8qSDJoBDyVBR-6tiMKyr7cOS_U";

/// Issue `evidence` as a compact SD-JWT VC carrying `status` in its signed
/// payload, as the Evidence issuance profile projects it. `evidence` must
/// support exactly `urn:example:concept:status-holds` as `true`.
fn sign_sd_jwt_vc_with_status(
    evidence: &Evidence,
    signing_key: &SigningKey,
    status: serde_json::Value,
) -> Vec<u8> {
    let disclosure = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!([
            STATUS_HOLDS_SALT,
            "urn:example:concept:status-holds",
            true
        ]))
        .expect("the disclosure serializes"),
    );
    assert_eq!(disclosure, STATUS_HOLDS_DISCLOSURE);
    let seconds = |instant: &str| {
        instant
            .parse::<DateTime<Utc>>()
            .expect("the instant parses")
            .timestamp()
    };
    let payload = serde_json::json!({
        "iss": evidence.provided_by,
        "sub": evidence.subjects[0].binding,
        "iat": seconds(&evidence.issued_at),
        "exp": seconds(&evidence.valid_until),
        "vct": evidence.is_conformant_to,
        "id": evidence.id,
        "jti": evidence.id,
        "_sd_alg": "sha-256",
        "status": status,
        "issuedBy": evidence.issued_by,
        "providedBy": evidence.provided_by,
        "supportsRequirement": evidence.supports_requirement,
        "purpose": evidence.purpose,
        "subjectBinding": evidence.subject_binding,
        "audience": evidence.audience,
        "assuranceProfile": evidence.assurance_profile,
        "observedAt": evidence.observed_at,
        "configurationRevision": evidence.configuration_revision,
        "requestNonce": evidence.request_nonce,
        "subjects": evidence.subjects,
        "_sd": [STATUS_HOLDS_DIGEST],
    });
    let key_id = public_jwk(signing_key)
        .kid
        .expect("the key identifier is derived");
    let header = serde_json::json!({"alg": "ES256", "kid": key_id, "typ": "dc+sd-jwt"});
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}~{disclosure}~",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
    .into_bytes()
}

/// Request evidence from a stub answering with `body` (of `media_type`),
/// using a client built with `status_options`, and hand the outcome of
/// `request_and_verify` to `inspect`.
fn request_and_verify_with_status_options<R>(
    spec_json: serde_json::Value,
    answer: impl FnOnce(&str, &SigningKey) -> (Vec<u8>, &'static str),
    status_options: &[(&str, serde_json::Value)],
    inspect: impl FnOnce(Python<'_>, PyResult<Bound<'_, PyAny>>) -> R,
) -> R {
    let signing_key = fresh_signing_key();
    let trusted_jwks = trusted_jwks_json(&signing_key);
    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let base_url = server.uri();

    Python::attach(|py| {
        let module = evidence_client_module(py);
        let options = pyo3::types::PyDict::new(py);
        for (name, value) in status_options {
            options
                .set_item(*name, python_json(py, value))
                .expect("the option is set");
        }
        let client = module
            .getattr("EvidenceClient")
            .expect("the class exists")
            .call(
                (
                    base_url.as_str(),
                    python_json(py, &trusted_jwks),
                    Vec::<String>::new(),
                    "test-token",
                ),
                Some(&options),
            )
            .expect("the client is constructed");
        let prepared = client
            .call_method1("prepare", (python_json(py, &spec_json),))
            .expect("the specification is accepted");
        let nonce: String = prepared
            .getattr("request_nonce")
            .expect("the nonce getter exists")
            .extract()
            .expect("the nonce is a string");
        let (body, media_type) = answer(&nonce, &signing_key);
        runtime.block_on(
            Mock::given(method("POST"))
                .and(path_matcher("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, media_type),
                )
                .expect(1)
                .mount(&server),
        );
        inspect(py, client.call_method1("request_and_verify", (&prepared,)))
    })
}

fn status_bearing_spec() -> serde_json::Value {
    let mut spec = request_spec_json();
    spec["response_format"] = serde_json::json!("sd-jwt-vc");
    spec["provided_by"] = serde_json::json!(CLOSED_PROVIDER);
    spec
}

fn status_bearing_answer(nonce: &str, signing_key: &SigningKey) -> (Vec<u8>, &'static str) {
    let evidence = Evidence {
        provided_by: CLOSED_PROVIDER.to_owned(),
        ..evidence_for(
            nonce,
            &format!("urn:evidence:subject:v1_{}", "S".repeat(43)),
        )
    };
    let status = serde_json::json!({
        "status_list": {"idx": 0, "uri": format!("{CLOSED_PROVIDER}/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA")}
    });
    (
        sign_sd_jwt_vc_with_status(&evidence, signing_key, status),
        "application/dc+sd-jwt",
    )
}

fn credential_status(verified: &Bound<'_, PyAny>) -> Option<String> {
    verified
        .getattr("credential_status")
        .expect("credential_status is exposed")
        .extract()
        .expect("credential_status is a string or None")
}

#[test]
fn an_unavailable_status_refuses_the_credential_by_default_and_under_refuse() {
    for options in [
        vec![],
        vec![("status_when_unavailable", serde_json::json!("refuse"))],
    ] {
        request_and_verify_with_status_options(
            status_bearing_spec(),
            status_bearing_answer,
            &options,
            |py, outcome| {
                let error = outcome.expect_err("an unavailable status is refused");
                let attribute = |name: &str| -> String {
                    error
                        .value(py)
                        .getattr(name)
                        .expect("the exception carries the attribute")
                        .extract()
                        .expect("the attribute is a string")
                };
                assert_eq!(attribute("kind"), "verification");
                assert_eq!(attribute("code"), "status");
            },
        );
    }
}

#[test]
fn under_accept_an_unavailable_status_verifies_and_reports_unavailable() {
    request_and_verify_with_status_options(
        status_bearing_spec(),
        status_bearing_answer,
        &[
            ("status_when_unavailable", serde_json::json!("accept")),
            ("maximum_status_list_bytes", serde_json::json!(2048)),
        ],
        |_, outcome| {
            let verified = outcome.expect("an unavailable status is accepted when configured");
            assert_eq!(credential_status(&verified).as_deref(), Some("unavailable"));
        },
    );
}

#[test]
fn a_credential_without_status_reports_no_credential_status() {
    request_and_verify_with_status_options(
        request_spec_json(),
        |nonce, signing_key| {
            (
                sign(
                    &evidence_for(
                        nonce,
                        &format!("urn:evidence:subject:v1_{}", "N".repeat(43)),
                    ),
                    signing_key,
                ),
                EVIDENCE_JWS_MEDIA_TYPE,
            )
        },
        &[("status_when_unavailable", serde_json::json!("accept"))],
        |_, outcome| {
            let verified = outcome.expect("a credential without status verifies");
            assert_eq!(credential_status(&verified), None);
        },
    );
}

/// The client key the progressive profile authenticates with: a synthetic
/// P-256 key, handed to `from_profile` in memory.
fn profile_client_key() -> serde_json::Value {
    serde_json::json!({
        "kty": "EC", "crv": "P-256", "alg": "ES256",
        "kid": "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo",
        "d": "MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4",
        "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU",
    })
}

/// Run one progressive `request()` against a stub deployment whose evidence
/// route answers with `answer(request_nonce, signing_key)`, through a client
/// built from a profile, and hand the outcome to `inspect`.
fn progressive_outcome<R>(
    response_format: &str,
    provided_by: &str,
    answer: fn(&str, &SigningKey) -> (Vec<u8>, &'static str),
    inspect: impl FnOnce(Python<'_>, PyResult<Bound<'_, PyAny>>) -> R,
) -> R {
    let signing_key = fresh_signing_key();
    let runtime = tokio::runtime::Runtime::new().expect("the stub's runtime starts");
    let server = runtime.block_on(MockServer::start());
    let origin = server.uri();
    let json = |body: serde_json::Value, media: &str| {
        ResponseTemplate::new(200)
            .insert_header("traceparent", TRACEPARENT)
            .set_body_raw(body.to_string(), media)
    };
    let revision = format!("sha256:{}", "0".repeat(64));
    let contracts = serde_json::json!({
        "apiVersion": "id.registrystack.org/formats/evidence/client-contracts/v1",
        "kind": "EvidenceClientContracts",
        "assuranceProfile": "local",
        "audience": "urn:example:audience",
        "issuedBy": "urn:example:issuer",
        "providedBy": provided_by,
        "definitions": [{
            "handle": "status-holds",
            "requirement": "urn:example:requirement:v1",
            "configurationRevision": revision,
            "kind": "criterion",
            "evidenceType": "urn:example:evidence-type:v1",
            "purpose": "example-purpose",
            "responseFormats": [response_format],
            "referenceFrameworks": ["urn:example:framework:v1"],
            "subjects": [{
                "role": "subject",
                "cardinality": "one",
                "selector": {
                    "profile": "national-id",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 64,
                    "fields": [{"type": "string", "name": "record_reference", "minimumBytes": 1, "maximumBytes": 64}]
                }
            }],
            "concepts": [{"handle": "status-holds", "concept": "urn:example:concept:status-holds", "required": true, "form": {"type": "boolean"}}]
        }]
    });
    runtime.block_on(async {
        Mock::given(method("GET"))
            .and(path_matcher("/.well-known/oauth-protected-resource"))
            .respond_with(
                json(
                    serde_json::json!({
                        "resource": origin, "authorization_servers": [origin],
                        "jwks_uri": format!("{origin}/.well-known/evidence/jwks.json"),
                        "bearer_methods_supported": ["header"],
                    }),
                    "application/json",
                )
                .insert_header("registry-posture", "development"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_matcher("/.well-known/oauth-authorization-server"))
            .respond_with(json(
                serde_json::json!({
                    "issuer": origin, "token_endpoint": format!("{origin}/token"),
                    "grant_types_supported": ["client_credentials"],
                    "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                }),
                "application/json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_matcher("/.well-known/evidence/jwks.json"))
            .respond_with(json(
                trusted_jwks_json(&signing_key),
                "application/jwk-set+json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path_matcher("/token"))
            .respond_with(json(
                serde_json::json!({
                    "access_token": "profile-token", "token_type": "Bearer",
                    "expires_in": 300, "scope": "evidence:invoke",
                }),
                "application/json",
            ))
            .mount(&server)
            .await;
        let answering_key = signing_key.clone();
        Mock::given(method("POST"))
            .and(path_matcher("/v1/evidence"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("the request is JSON");
                let nonce = body["requestNonce"]
                    .as_str()
                    .expect("the request carries a nonce");
                let (payload, media) = answer(nonce, &answering_key);
                ResponseTemplate::new(200)
                    .insert_header("traceparent", TRACEPARENT)
                    .set_body_raw(payload, media)
            })
            .expect(1)
            .mount(&server)
            .await;
    });

    let directory = std::env::temp_dir().join(format!(
        "evidence-py-progressive-status-{}-{}",
        std::process::id(),
        response_format
    ));
    fs::create_dir_all(&directory).expect("the profile directory is created");
    fs::write(
        directory.join("reviewed-contracts.json"),
        contracts.to_string(),
    )
    .expect("the contracts are written");
    let profile_path = directory.join("client.json");
    fs::write(
        &profile_path,
        serde_json::json!({
            "apiVersion": "id.registrystack.org/formats/evidence/client-profile/v1",
            "kind": "EvidenceClientProfile", "baseUrl": origin, "clientId": "profile-client",
            "privateKey": {"type": "environment", "variable": "UNUSED_PROGRESSIVE_STATUS_KEY"},
            "trust": {"type": "local-loopback-discovery"},
            "contracts": {"type": "reviewed", "file": "reviewed-contracts.json"},
            "oauth": {
                "clientAssertionAudience": origin, "resource": "urn:registry:evidence",
                "scopes": ["evidence:invoke"],
            },
            "expected": {"definitions": {"status-holds": {
                "configurationRevision": revision,
                "evidenceType": "urn:example:evidence-type:v1",
                "purpose": "example-purpose", "assuranceProfile": "local",
                "responseFormat": response_format,
            }}},
        })
        .to_string(),
    )
    .expect("the profile is written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for file in ["client.json", "reviewed-contracts.json"] {
            fs::set_permissions(directory.join(file), fs::Permissions::from_mode(0o600))
                .expect("the file mode is set");
        }
    }

    let outcome = Python::attach(|py| {
        let module = evidence_client_module(py);
        let client = module
            .getattr("EvidenceClient")
            .expect("the class exists")
            .call_method1(
                "from_profile",
                (
                    profile_path.to_str().expect("the path is UTF-8"),
                    python_json(py, &profile_client_key()),
                ),
            )
            .expect("the profile client is constructed");
        let kwargs = pyo3::types::PyDict::new(py);
        kwargs
            .set_item("handle", "status-holds")
            .expect("the handle is set");
        kwargs
            .set_item("response_format", response_format)
            .expect("the format is set");
        kwargs
            .set_item("record_reference", "R-001")
            .expect("the selector is set");
        inspect(py, client.call_method("request", (), Some(&kwargs)))
    });
    fs::remove_dir_all(&directory).expect("the profile directory is removed");
    outcome
}

#[test]
fn a_progressive_result_without_a_credential_status_reports_none() {
    progressive_outcome(
        "signed-jws",
        "urn:example:provider",
        |nonce, signing_key| {
            (
                sign(
                    &evidence_for(
                        nonce,
                        &format!("urn:evidence:subject:v1_{}", "P".repeat(43)),
                    ),
                    signing_key,
                ),
                EVIDENCE_JWS_MEDIA_TYPE,
            )
        },
        |_, outcome| {
            let result = outcome.expect("the progressive request verifies");
            assert_eq!(credential_status(&result), None);
        },
    );
}

#[test]
fn a_progressive_credential_whose_status_list_is_unavailable_is_refused_by_default() {
    progressive_outcome(
        "sd-jwt-vc",
        CLOSED_PROVIDER,
        status_bearing_answer,
        |py, outcome| {
            let error = outcome.expect_err("an unavailable status is refused");
            let attribute = |name: &str| -> String {
                error
                    .value(py)
                    .getattr(name)
                    .expect("the exception carries the attribute")
                    .extract()
                    .expect("the attribute is a string")
            };
            assert_eq!(attribute("kind"), "verification");
            assert_eq!(attribute("code"), "status");
        },
    );
}
