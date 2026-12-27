//! Golden fixture for the Python suite's `discover`/`fetch_jwks` stubs and for
//! a direct Rust-side check that a stored response still verifies.
//!
//! A Python test cannot sign an Evidence response itself: the crates that can
//! (`registry-evidence-verifier` and `registry-evidence-client`) keep their
//! test signers `#[cfg(test)]`-private, so this file builds one directly with
//! `registry-platform-crypto`, the same way those crates' own tests do, and
//! the same way `crates/registry-evidence-client-node/tests/golden_fixture.rs`
//! does for the Node suite. The two fixture generators are deliberately
//! duplicated rather than shared: factoring the pattern out into a common
//! test-support crate is a real option, but a decision this task did not ask
//! to make.
//!
//! Regenerate with:
//! ```text
//! cargo test -p registry-evidence-client-py --test golden_fixture -- --ignored regenerate_golden_fixture
//! ```
//! The signing key is generated fresh every run and discarded; only its
//! public half is committed, inside `tests/fixtures/jwks.json`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]

use std::{fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use p256::{ecdsa::SigningKey, elliptic_curve::Generate as _};
// This file is a separate integration-test crate, and Cargo auto-links two
// different crates under the identical name `registry_evidence_client` here:
// this package's own compiled library (its `[lib] name`) and the wrapped SDK
// crate (`registry-evidence-client`, a `[dependencies]` entry with no custom
// lib name of its own). Both entries genuinely belong to the extern prelude
// under the same string, so unlike `src/lib.rs` (where the leading `::` picks
// between a same-named crate-root item and a single extern crate), a leading
// `::` alone cannot disambiguate two same-named extern crates. The SDK crate
// is instead pulled in under its own alias, `evidence_client_sdk` (see this
// crate's `Cargo.toml`), so every reference below is unambiguous by
// construction.
use evidence_client_sdk::{
    AssertionChannel, AssuranceProfile, ChannelKind, Evidence, EvidenceObjectType,
    EvidenceVerificationPolicyDocument, ExpectedFormDocument, ExpectedOutputDocument,
    ExpectedScalarFormDocument, ExpectedSubjectDocument, JwksDocument, PresentedCredential,
    PublicValue, SubjectBinding, SubjectBindingMode, SubjectLinkMode, SupportedValue,
};
use registry_evidence_verifier::{
    model::FlattenedJws, verifier::verify_flattened_jws, EVIDENCE_JWS_CTY, EVIDENCE_JWS_TYP,
    EVIDENCE_SCHEMA_V1,
};
use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};

/// Canonical all-zero nonce for offline fixture evaluation, matching the
/// convention `registry-evidence-verifier`'s own fixtures use. A real request
/// always carries a freshly generated nonce; this fixture never goes through
/// `prepare`, so there is nothing independent to match it against.
const FIXTURE_NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The instant the committed response is signed for, shared by the generator
/// and by every check that reads the result, so nothing has to re-derive it
/// from the committed bytes.
const FIXTURE_ISSUED_AT: &str = "2026-08-01T00:00:00Z";

/// Thirty days past `FIXTURE_ISSUED_AT`, which is also the acceptance ceiling
/// the committed policy states. It has to stay inside the
/// `maximumAssertionLifetimeSeconds` bound the verification-policy contract
/// sets, or the fixture would model a policy no conformant relying party could
/// express. Nothing here needs a longer window: the checks that read the
/// committed response verify at a pinned instant rather than at the wall clock,
/// and the real-clock path is covered by signing fresh evidence instead.
const FIXTURE_LIFETIME_DAYS: i64 = 30;

fn fixtures_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"))
}

fn fixture_issued_at() -> DateTime<Utc> {
    FIXTURE_ISSUED_AT
        .parse()
        .expect("the fixture instant parses")
}

/// A fresh P-256 signer under its RFC 7638 thumbprint key id. The private half never
/// leaves the process that made it: regeneration commits only the public key,
/// and the real-clock check below discards the whole pair when it returns.
fn fixture_signer() -> LocalJwkSigner {
    let signing_key = SigningKey::generate();
    let public = signing_key.verifying_key().to_sec1_point(false);
    let mut private_jwk = PrivateJwk {
        pub_key: None,
        priv_key: None,
        kty: "EC".to_owned(),
        kid: None,
        alg: Some("ES256".to_owned()),
        crv: Some("P-256".to_owned()),
        d: Some(URL_SAFE_NO_PAD.encode(signing_key.to_bytes())),
        x: public.x().map(|value| URL_SAFE_NO_PAD.encode(value)),
        y: public.y().map(|value| URL_SAFE_NO_PAD.encode(value)),
        n: None,
        e: None,
        p: None,
        q: None,
        dp: None,
        dq: None,
        qi: None,
    };
    private_jwk.kid = Some(private_jwk.public().jkt().expect("the thumbprint computes"));
    LocalJwkSigner::new(private_jwk).expect("the generated key signs")
}

fn public_jwks(signer: &LocalJwkSigner) -> JwksDocument {
    JwksDocument {
        keys: vec![serde_json::to_value(signer.public_jwk()).expect("the public key serializes")],
    }
}

fn assert_fixture_shape(evidence: &Evidence) {
    assert_eq!(evidence.request_nonce, Some(FIXTURE_NONCE.to_owned()));
    assert_eq!(evidence.subjects.len(), 1);
    assert_eq!(evidence.subjects[0].role, "subject");
    assert_eq!(evidence.supported_values.len(), 1);
    assert!(matches!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    ));
}

fn fixture_evidence(issued_at: DateTime<Utc>, valid_until: DateTime<Utc>) -> Evidence {
    Evidence {
        schema: EVIDENCE_SCHEMA_V1.to_owned(),
        assurance_profile: AssuranceProfile::Local,
        subject_binding: SubjectBindingMode::AudienceScoped,
        channel: ChannelKind::Source,
        presented_credential: None,
        request_nonce: Some(FIXTURE_NONCE.to_owned()),
        id: "urn:example:evidence:python-fixture".to_owned(),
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
            binding: format!("urn:evidence:subject:v1_{}", "A".repeat(43)),
        }],
        supported_values: vec![SupportedValue {
            provides_value_for: "urn:example:concept:status-holds".to_owned(),
            value: PublicValue::Boolean(true),
        }],
    }
}

/// The same assertion, stated as obtained from a credential a holder
/// presented: issued one day before the observation.
fn holder_presented_fixture_evidence(
    issued_at: DateTime<Utc>,
    valid_until: DateTime<Utc>,
) -> Evidence {
    let (channel, presented_credential) = AssertionChannel::HolderPresented(
        PresentedCredential::new(
            "national-id",
            "https://issuer.example",
            "https://credentials.example/identity",
            issued_at - ChronoDuration::days(1),
            SubjectLinkMode::AttributeMatch,
        )
        .expect("the credential members are in contract"),
    )
    .into_members();
    Evidence {
        channel,
        presented_credential,
        ..fixture_evidence(issued_at, valid_until)
    }
}

fn fixture_policy_document(evidence: &Evidence) -> EvidenceVerificationPolicyDocument {
    EvidenceVerificationPolicyDocument {
        api_version: Default::default(),
        kind: Default::default(),
        expected_assurance_profile: evidence.assurance_profile,
        issued_by: evidence.issued_by.clone(),
        provided_by: evidence.provided_by.clone(),
        requirement: evidence.supports_requirement.clone(),
        evidence_type: evidence.is_conformant_to.clone(),
        purpose: evidence.purpose.clone(),
        audience: evidence
            .audience
            .clone()
            .expect("the fixture is audience-scoped"),
        configuration_revision: evidence.configuration_revision.clone(),
        request_nonce: evidence
            .request_nonce
            .clone()
            .expect("the fixture is audience-scoped"),
        expected_subjects: evidence
            .subjects
            .iter()
            .map(|subject| ExpectedSubjectDocument {
                role: subject.role.clone(),
                binding: subject.binding.clone(),
            })
            .collect(),
        expected_outputs: evidence
            .supported_values
            .iter()
            .map(|value| ExpectedOutputDocument {
                handle: "status-holds".to_owned(),
                concept: value.provides_value_for.clone(),
                required: true,
                form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
            })
            .collect(),
        revoked_key_ids: Vec::new(),
        accepted_channels: vec![ChannelKind::Source],
        maximum_credential_age_seconds: None,
        maximum_assertion_lifetime_seconds: (FIXTURE_LIFETIME_DAYS * 24 * 60 * 60) as u64,
        clock_skew_seconds: 30,
        credential_status: None,
    }
}

#[derive(serde::Serialize)]
struct ProtectedHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
    cty: &'static str,
}

async fn sign(evidence: &Evidence, signer: &LocalJwkSigner) -> FlattenedJws {
    let payload = serde_json::to_vec(evidence).expect("evidence serializes");
    let protected = serde_json::to_vec(&ProtectedHeader {
        alg: "ES256",
        kid: signer.key_id(),
        typ: EVIDENCE_JWS_TYP,
        cty: EVIDENCE_JWS_CTY,
    })
    .expect("protected header serializes");

    let protected = URL_SAFE_NO_PAD.encode(protected);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{protected}.{payload}");
    let signature = signer
        .sign(signing_input.as_bytes())
        .await
        .expect("the fixture key signs");

    FlattenedJws {
        protected,
        payload,
        signature: URL_SAFE_NO_PAD.encode(signature),
    }
}

fn write_pretty<T: serde::Serialize>(path: &Path, value: &T) {
    let mut json = serde_json::to_string_pretty(value).expect("the fixture serializes");
    json.push('\n');
    fs::write(path, json).unwrap_or_else(|error| panic!("writing {path:?} failed: {error}"));
}

/// Rewrites the three committed fixture files from a freshly generated key,
/// used once and discarded here. Not run by the ordinary suite; see the
/// module doc comment for the exact command.
#[tokio::test]
#[ignore = "rewrites the committed fixture files"]
async fn regenerate_golden_fixture() {
    let signer = fixture_signer();

    let issued_at = fixture_issued_at();
    let valid_until = issued_at + ChronoDuration::days(FIXTURE_LIFETIME_DAYS);
    let evidence = fixture_evidence(issued_at, valid_until);
    let policy_document = fixture_policy_document(&evidence);
    let jws = sign(&evidence, &signer).await;
    let jwks = public_jwks(&signer);

    let dir = fixtures_dir();
    fs::create_dir_all(dir).expect("the fixtures directory can be created");
    write_pretty(&dir.join("response.jws.json"), &jws);
    write_pretty(
        &dir.join("response.holder-presented.jws.json"),
        &sign(
            &holder_presented_fixture_evidence(issued_at, valid_until),
            &signer,
        )
        .await,
    );
    write_pretty(&dir.join("jwks.json"), &jwks);
    write_pretty(&dir.join("policy.json"), &policy_document);
}

/// The committed policy fixture stands for a document a relying party writes,
/// so the frozen verification-policy contract is what decides whether it is a
/// policy anyone could actually adopt. It once was not: it named an acceptance
/// window longer than the contract's own ceiling, which made the fixture a model
/// of something no conformant relying party could express.
#[test]
fn the_committed_policy_conforms_to_the_verification_policy_contract() {
    let contract: serde_norway::Value = serde_norway::from_slice(include_bytes!(
        "../../../products/evidence/contracts/verification-policy.schema.yaml"
    ))
    .expect("the verification policy contract is YAML");
    let contract = serde_json::to_value(contract).expect("the contract converts to JSON");
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .compile(&contract)
        .expect("the verification policy contract compiles");

    let policy: serde_json::Value = serde_json::from_slice(
        &fs::read(fixtures_dir().join("policy.json")).expect("the policy fixture exists"),
    )
    .expect("the policy fixture parses");
    let violations: Vec<String> = match validator.validate(&policy) {
        Ok(()) => Vec::new(),
        Err(errors) => errors
            .map(|error| format!("{error}, at {}", error.instance_path))
            .collect(),
    };
    assert!(
        violations.is_empty(),
        "the committed policy fixture violates its contract:\n{}",
        violations.join("\n")
    );
}

/// Confirms the committed response, key set, and policy still agree, at an
/// instant inside the acceptance window the fixture states rather than at the
/// wall clock, so the Python suite can trust `jwks.json` and
/// `response.jws.json` without re-deriving them. Pinning the instant is what
/// lets the fixture carry a lifetime a relying party could adopt: it does not
/// have to outlive the gaps between regenerations.
#[test]
fn the_committed_fixture_verifies_at_its_pinned_instant() {
    let dir = fixtures_dir();
    let jws_bytes = fs::read(dir.join("response.jws.json")).expect("the response fixture exists");
    let jwks: JwksDocument =
        serde_json::from_slice(&fs::read(dir.join("jwks.json")).expect("the JWKS fixture exists"))
            .expect("the JWKS fixture parses");
    let policy_document: EvidenceVerificationPolicyDocument = serde_json::from_slice(
        &fs::read(dir.join("policy.json")).expect("the policy fixture exists"),
    )
    .expect("the policy fixture parses");

    let policy = policy_document
        .try_into_policy(fixture_issued_at() + ChronoDuration::days(1))
        .expect("the committed policy states bounds its contract allows");
    let evidence = verify_flattened_jws(&jws_bytes, &jwks, &policy).expect("the fixture verifies");

    assert_fixture_shape(&evidence);
}

/// The committed holder-presented response is refused under the committed
/// policy, which accepts `source` only, and verifies, exposing its presented
/// credential, once the policy names the channel.
#[test]
fn the_committed_holder_presented_fixture_verifies_only_where_the_channel_is_accepted() {
    let dir = fixtures_dir();
    let jws_bytes = fs::read(dir.join("response.holder-presented.jws.json"))
        .expect("the holder-presented response fixture exists");
    let jwks: JwksDocument =
        serde_json::from_slice(&fs::read(dir.join("jwks.json")).expect("the JWKS fixture exists"))
            .expect("the JWKS fixture parses");
    let policy_document: EvidenceVerificationPolicyDocument = serde_json::from_slice(
        &fs::read(dir.join("policy.json")).expect("the policy fixture exists"),
    )
    .expect("the policy fixture parses");
    let now = fixture_issued_at() + ChronoDuration::days(1);

    let default_policy = policy_document
        .clone()
        .try_into_policy(now)
        .expect("the committed policy states bounds its contract allows");
    assert!(verify_flattened_jws(&jws_bytes, &jwks, &default_policy).is_err());

    let accepting = EvidenceVerificationPolicyDocument {
        accepted_channels: vec![ChannelKind::Source, ChannelKind::HolderPresented],
        ..policy_document
    }
    .try_into_policy(now)
    .expect("the policy states bounds its contract allows");
    let evidence =
        verify_flattened_jws(&jws_bytes, &jwks, &accepting).expect("the accepted channel verifies");
    assert_eq!(evidence.channel, ChannelKind::HolderPresented);
    assert_eq!(
        evidence
            .presented_credential
            .expect("a holder-presented assertion carries its credential")
            .trust_entry,
        "national-id"
    );
}

/// The real-clock half of the same coverage. A response signed now and verified
/// now keeps the wall-clock path through `try_into_policy` and
/// `verify_flattened_jws` exercised, without any committed file having to stay
/// current for years to do it.
#[tokio::test]
async fn a_freshly_signed_response_verifies_against_the_real_clock() {
    let signer = fixture_signer();
    let issued_at = Utc::now();
    let valid_until = issued_at + ChronoDuration::days(FIXTURE_LIFETIME_DAYS);
    let evidence = fixture_evidence(issued_at, valid_until);
    let policy_document = fixture_policy_document(&evidence);
    let jws_bytes = serde_json::to_vec(&sign(&evidence, &signer).await)
        .expect("the signed response serializes");

    let policy = policy_document
        .try_into_policy(Utc::now())
        .expect("the fixture policy states bounds its contract allows");
    let verified = verify_flattened_jws(&jws_bytes, &public_jwks(&signer), &policy)
        .expect("a freshly signed response verifies");

    assert_fixture_shape(&verified);
}
