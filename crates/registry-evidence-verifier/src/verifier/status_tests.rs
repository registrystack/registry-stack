//! Credential status under the version 2 verification policies
//! (`sd-jwt-vc-profile-v2.yaml`, `holder-bound-profile-v2.yaml`,
//! `status-list-profile.yaml`): where a `status` claim may sit, its shape and
//! origin, and the decision a fetched or missing list yields.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use super::tests::{
    disclosure_digest, encode_disclosure, fixture_evidence, fixture_signer, holder_bound_evidence,
    holder_bound_policy_document, holder_public_key, join_sd_jwt, policy_for, sd_jwt_claims,
    sign_compact_jwt, split_issued_sd_jwt, valid_presentation, verification_instant, KEY_ID,
    PRIVATE_JWK, RETIRED_PRIVATE_JWK,
};
use super::*;
use crate::fixtures::jwks_document;
use crate::model::HolderPublicKey;
use crate::status_list::{encode, StatusPolicyError};

const ISSUER: &str = "https://evidence.example";
const LIST_URI: &str = "https://evidence.example/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";

fn status_claim(idx: u64) -> Value {
    json!({"status_list": {"idx": idx, "uri": LIST_URI}})
}

/// The fixture assertion issued by an https provider, which a status list
/// can share an origin with.
fn https_evidence() -> Evidence {
    Evidence {
        provided_by: ISSUER.to_owned(),
        ..fixture_evidence()
    }
}

fn v2(policy: EvidenceVerificationPolicy) -> EvidenceVerificationPolicy {
    policy.with_credential_status(CredentialStatusPolicy::default())
}

fn accepting() -> CredentialStatusPolicy {
    CredentialStatusPolicy::new(
        WhenUnavailable::Accept,
        CredentialStatusPolicy::DEFAULT_MAXIMUM_LIST_BYTES,
    )
    .expect("policy builds")
}

/// Issue `evidence` as an SD-JWT VC carrying `status` in its signed payload.
async fn issued_with_status(
    evidence: &Evidence,
    holder_key: Option<&HolderPublicKey>,
    status: Option<Value>,
) -> (String, JwksDocument) {
    let signer = fixture_signer().await;
    let mut input = crate::sdjwt_vc::issuance_input(evidence, holder_key, &BTreeMap::new())
        .expect("evidence maps");
    input.status = status;
    let serialized = signer
        .sign_sd_jwt_vc(input)
        .await
        .expect("SD-JWT VC serializes");
    let jwks = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
    (serialized, jwks)
}

/// Re-sign an issued credential over mutated claims, keeping its
/// disclosures and adding `extra` ones whose digests the payload commits to.
async fn reissued(
    serialized: &str,
    mutate: impl FnOnce(&mut Map<String, Value>),
    extra: &[String],
) -> String {
    let (jwt, mut disclosures) = split_issued_sd_jwt(serialized);
    let mut claims = sd_jwt_claims(&jwt);
    mutate(&mut claims);
    if !extra.is_empty() {
        let root = claims
            .get_mut("_sd")
            .and_then(Value::as_array_mut)
            .expect("root digest array");
        root.extend(
            extra
                .iter()
                .map(|disclosure| json!(disclosure_digest(disclosure))),
        );
        root.sort_by(|left, right| left.as_str().cmp(&right.as_str()));
        disclosures.extend(extra.iter().cloned());
    }
    let header = json!({"alg": "ES256", "kid": KEY_ID, "typ": EVIDENCE_SD_JWT_VC_TYP});
    let payload = serde_json::to_vec(&claims).expect("claims serialize");
    join_sd_jwt(
        &sign_compact_jwt(&header, &payload, PRIVATE_JWK).await,
        &disclosures,
    )
}

/// A status list token for [`LIST_URI`] holding valid, revoked and
/// suspended at indexes 0, 1 and 2, signed with `private_jwk` under `kid`.
async fn list_token(private_jwk: &str, kid: &str, iat: i64, exp: i64) -> Vec<u8> {
    let mut values = vec![0_u8; 64];
    values[1] = 1;
    values[2] = 2;
    values[3] = 3;
    let claims = json!({
        "sub": LIST_URI,
        "iat": iat,
        "exp": exp,
        "ttl": 300,
        "status_list": {"bits": 2, "lst": URL_SAFE_NO_PAD.encode(encode(2, &values).expect("list encodes"))},
    });
    let header = json!({"alg": "ES256", "typ": "statuslist+jwt", "kid": kid});
    sign_compact_jwt(
        &header,
        &serde_json::to_vec(&claims).expect("claims serialize"),
        private_jwk,
    )
    .await
    .into_bytes()
}

async fn current_list() -> Vec<u8> {
    let now = verification_instant().timestamp();
    list_token(PRIVATE_JWK, KEY_ID, now - 60, now + 3600).await
}

fn now() -> DateTime<Utc> {
    verification_instant()
}

#[tokio::test]
async fn a_credential_without_status_verifies_under_both_versions_and_reports_none() {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, None).await;
    for policy in [
        policy_for(&evidence, now()),
        v2(policy_for(&evidence, now())),
    ] {
        let report =
            verify_sd_jwt_vc_report(serialized.as_bytes(), &jwks, &policy).expect("verifies");
        assert!(report.currently_valid);
        assert_eq!(report.status, None);
        assert_eq!(report.evidence, evidence);
    }
}

#[tokio::test]
async fn a_version_1_policy_refuses_a_credential_carrying_status() {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(0))).await;
    assert_eq!(
        verify_sd_jwt_vc_report(serialized.as_bytes(), &jwks, &policy_for(&evidence, now())).err(),
        Some(VerificationError::Payload)
    );
}

#[tokio::test]
async fn a_version_2_policy_reads_the_signed_status_reference() {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(412))).await;
    let report = verify_sd_jwt_vc_report(
        serialized.as_bytes(),
        &jwks,
        &v2(policy_for(&evidence, now())),
    )
    .expect("verifies");
    let reference = report.status.expect("status reference");
    assert_eq!(reference.uri(), LIST_URI);
    assert_eq!(reference.idx(), 412);
    assert_eq!(report.evidence, evidence);
}

#[tokio::test]
async fn a_status_that_is_not_exactly_a_status_list_reference_is_refused_under_policy() {
    let evidence = https_evidence();
    let policy = v2(policy_for(&evidence, now()));
    for (name, status) in [
        ("not an object", json!("revoked")),
        ("no status_list", json!({"idx": 1, "uri": LIST_URI})),
        (
            "extra member",
            json!({"status_list": {"idx": 1, "uri": LIST_URI, "bits": 2}}),
        ),
        ("missing idx", json!({"status_list": {"uri": LIST_URI}})),
        (
            "negative idx",
            json!({"status_list": {"idx": -1, "uri": LIST_URI}}),
        ),
        ("missing uri", json!({"status_list": {"idx": 1}})),
        (
            "plain http",
            json!({"status_list": {"idx": 1, "uri": "http://evidence.example/status/v1/lists/a"}}),
        ),
        (
            "another origin",
            json!({"status_list": {"idx": 1, "uri": "https://status.example/status/v1/lists/a"}}),
        ),
        (
            "another port",
            json!({"status_list": {"idx": 1, "uri": "https://evidence.example:8443/lists/a"}}),
        ),
    ] {
        let (serialized, jwks) = issued_with_status(&evidence, None, Some(status)).await;
        assert_eq!(
            verify_sd_jwt_vc_report(serialized.as_bytes(), &jwks, &policy).err(),
            Some(VerificationError::Policy),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_list_on_another_origin_is_refused_when_iss_is_not_https() {
    // The fixture provider is a URN, so no list can share its origin.
    let evidence = fixture_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(0))).await;
    assert_eq!(
        verify_sd_jwt_vc_report(
            serialized.as_bytes(),
            &jwks,
            &v2(policy_for(&evidence, now()))
        )
        .err(),
        Some(VerificationError::Policy)
    );
}

#[tokio::test]
async fn a_disclosed_status_is_refused_under_a_version_2_policy() {
    let evidence = https_evidence();
    let (issued, jwks) = issued_with_status(&evidence, None, None).await;
    let disclosure = encode_disclosure("c2FsdHNhbHRzYWx0c2FsdA", "status", status_claim(0));
    let forged = reissued(&issued, |_| {}, &[disclosure]).await;
    assert_eq!(
        verify_sd_jwt_vc_report(forged.as_bytes(), &jwks, &v2(policy_for(&evidence, now()))).err(),
        Some(VerificationError::Policy)
    );

    // Signed and disclosed at once is refused too: the disclosure can never
    // stand in for, or shadow, the signed reference.
    let (signed, _) = issued_with_status(&evidence, None, Some(status_claim(0))).await;
    let disclosure = encode_disclosure("c2FsdHNhbHRzYWx0c2FsdA", "status", status_claim(1));
    let both = reissued(&signed, |_| {}, &[disclosure]).await;
    assert!(
        verify_sd_jwt_vc_report(both.as_bytes(), &jwks, &v2(policy_for(&evidence, now()))).is_err()
    );
}

#[tokio::test]
async fn a_status_the_issuer_signed_after_issuance_is_read_from_the_payload() {
    let evidence = https_evidence();
    let (issued, jwks) = issued_with_status(&evidence, None, None).await;
    // Re-signed by the issuer key: accepted and read.
    let resigned = reissued(
        &issued,
        |claims| {
            claims.insert("status".to_owned(), status_claim(2));
        },
        &[],
    )
    .await;
    let report = verify_sd_jwt_vc_report(
        resigned.as_bytes(),
        &jwks,
        &v2(policy_for(&evidence, now())),
    )
    .expect("verifies");
    assert_eq!(report.status.map(|reference| reference.idx()), Some(2));
}

/// The full relying-party flow on one credential per entry value.
async fn decided(
    idx: u64,
    token: Option<&[u8]>,
    status: &CredentialStatusPolicy,
) -> (StatusOutcome, Result<(), VerificationError>) {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(idx))).await;
    let policy = policy_for(&evidence, now()).with_credential_status(*status);
    let report = verify_sd_jwt_vc_report(serialized.as_bytes(), &jwks, &policy).expect("verifies");
    let reference = report.status.expect("status reference");
    let outcome = check_credential_status(
        &reference,
        token,
        &jwks,
        &policy.revoked_key_ids,
        policy.now,
        policy.credential_status().expect("version 2"),
    );
    (outcome, status.decide(outcome))
}

#[tokio::test]
async fn revoked_and_suspended_credentials_are_refused_under_every_policy() {
    let token = current_list().await;
    for status in [CredentialStatusPolicy::default(), accepting()] {
        assert_eq!(
            decided(0, Some(&token), &status).await,
            (StatusOutcome::Valid, Ok(()))
        );
        assert_eq!(
            decided(1, Some(&token), &status).await,
            (StatusOutcome::Revoked, Err(VerificationError::Status))
        );
        assert_eq!(
            decided(2, Some(&token), &status).await,
            (StatusOutcome::Suspended, Err(VerificationError::Status))
        );
        // A value Evidence never writes is revoked.
        assert_eq!(
            decided(3, Some(&token), &status).await,
            (StatusOutcome::Revoked, Err(VerificationError::Status))
        );
    }
}

#[tokio::test]
async fn an_unavailable_list_is_refused_by_default_and_accepted_only_as_unavailable() {
    let at = verification_instant().timestamp();
    let expired = list_token(PRIVATE_JWK, KEY_ID, at - 7200, at - 1).await;
    let retired_kid = kid_of(RETIRED_PRIVATE_JWK);
    let other_key = list_token(RETIRED_PRIVATE_JWK, &retired_kid, at - 60, at + 3600).await;
    let borrowed_kid = list_token(RETIRED_PRIVATE_JWK, KEY_ID, at - 60, at + 3600).await;
    let current = current_list().await;
    let cases: [(&str, Option<&[u8]>, u64, StatusUnavailable); 5] = [
        ("unreachable", None, 0, StatusUnavailable::NotFetched),
        ("expired", Some(&expired), 0, StatusUnavailable::Expired),
        (
            "another key",
            Some(&other_key),
            0,
            StatusUnavailable::UnknownKey,
        ),
        (
            "borrowed kid",
            Some(&borrowed_kid),
            0,
            StatusUnavailable::BadSignature,
        ),
        (
            "index past the list",
            Some(&current),
            100_000,
            StatusUnavailable::IndexOutOfBounds,
        ),
    ];
    for (name, token, idx, reason) in cases {
        let unavailable = StatusOutcome::Unavailable(reason);
        assert_eq!(
            decided(idx, token, &CredentialStatusPolicy::default()).await,
            (unavailable, Err(VerificationError::Status)),
            "{name} under the default policy"
        );
        let (outcome, decision) = decided(idx, token, &accepting()).await;
        assert_eq!(
            (outcome, decision),
            (unavailable, Ok(())),
            "{name} under accept"
        );
        assert_ne!(outcome, StatusOutcome::Valid, "{name} is never valid");
    }
}

/// The strict one-call verifier fetches no list, so a status-bearing
/// credential's status is unavailable: refused by default, accepted only
/// where the policy accepts an unavailable status.
#[tokio::test]
async fn the_strict_verifier_judges_a_status_bearing_credential_as_unavailable() {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(1))).await;
    assert_eq!(
        verify_sd_jwt_vc(
            serialized.as_bytes(),
            &jwks,
            &v2(policy_for(&evidence, now()))
        )
        .err(),
        Some(VerificationError::Status)
    );
    let accepted = policy_for(&evidence, now()).with_credential_status(accepting());
    assert_eq!(
        verify_sd_jwt_vc(serialized.as_bytes(), &jwks, &accepted).expect("accepted"),
        evidence
    );
}

#[tokio::test]
async fn the_strict_presentation_verifier_judges_a_status_bearing_credential_as_unavailable() {
    let evidence = Evidence {
        provided_by: ISSUER.to_owned(),
        ..holder_bound_evidence()
    };
    let (issued, jwks) =
        issued_with_status(&evidence, Some(&holder_public_key()), Some(status_claim(1))).await;
    let presentation = valid_presentation(&issued).await;
    let version_2 = HolderBoundPresentationPolicyDocument {
        api_version: HolderBoundPolicyApiVersion::V2,
        provided_by: ISSUER.to_owned(),
        ..holder_bound_policy_document()
    }
    .try_into_policy(verification_instant())
    .expect("policy builds");
    assert_eq!(
        verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &version_2).err(),
        Some(VerificationError::Status)
    );
    let accepted = version_2.with_credential_status(accepting());
    assert_eq!(
        verify_sd_jwt_vc_presentation(presentation.as_bytes(), &jwks, &accepted).expect("accepted"),
        evidence
    );
}

fn kid_of(private_jwk: &str) -> String {
    registry_platform_crypto::PrivateJwk::parse(private_jwk)
        .expect("key parses")
        .public()
        .jkt()
        .expect("thumbprint computes")
}

#[tokio::test]
async fn a_list_signed_by_a_revoked_key_or_over_the_size_bound_is_unavailable() {
    let evidence = https_evidence();
    let (serialized, jwks) = issued_with_status(&evidence, None, Some(status_claim(0))).await;
    let report = verify_sd_jwt_vc_report(
        serialized.as_bytes(),
        &jwks,
        &v2(policy_for(&evidence, now())),
    )
    .expect("verifies");
    let reference = report.status.expect("status reference");
    let token = current_list().await;
    let default = CredentialStatusPolicy::default();
    assert_eq!(
        check_credential_status(&reference, Some(&token), &jwks, &[], now(), &default),
        StatusOutcome::Valid
    );
    assert_eq!(
        check_credential_status(
            &reference,
            Some(&token),
            &jwks,
            &[KEY_ID.to_owned()],
            now(),
            &default
        ),
        StatusOutcome::Unavailable(StatusUnavailable::UnknownKey)
    );
    let small = CredentialStatusPolicy::new(WhenUnavailable::Refuse, token.len() as u64 - 1)
        .expect("policy builds");
    assert_eq!(
        check_credential_status(&reference, Some(&token), &jwks, &[], now(), &small),
        StatusOutcome::Unavailable(StatusUnavailable::TokenTooLarge)
    );
    assert_eq!(
        check_credential_status(
            &reference,
            Some(&token),
            &JwksDocument { keys: Vec::new() },
            &[],
            now(),
            &default
        ),
        StatusOutcome::Unavailable(StatusUnavailable::UnknownKey)
    );
}

#[tokio::test]
async fn a_holder_bound_presentation_carries_its_status_reference_under_version_2_only() {
    let evidence = Evidence {
        provided_by: ISSUER.to_owned(),
        ..holder_bound_evidence()
    };
    let (issued, jwks) =
        issued_with_status(&evidence, Some(&holder_public_key()), Some(status_claim(2))).await;
    let presentation = valid_presentation(&issued).await;
    let document = HolderBoundPresentationPolicyDocument {
        provided_by: ISSUER.to_owned(),
        ..holder_bound_policy_document()
    };

    let version_1 = document
        .clone()
        .try_into_policy(verification_instant())
        .expect("policy builds");
    assert_eq!(
        verify_sd_jwt_vc_presentation_report(presentation.as_bytes(), &jwks, &version_1).err(),
        Some(VerificationError::Payload)
    );

    let version_2 = HolderBoundPresentationPolicyDocument {
        api_version: HolderBoundPolicyApiVersion::V2,
        ..document
    }
    .try_into_policy(verification_instant())
    .expect("policy builds");
    let report = verify_sd_jwt_vc_presentation_report(presentation.as_bytes(), &jwks, &version_2)
        .expect("verifies");
    let reference = report.status.expect("status reference");
    assert_eq!(reference.idx(), 2);
    let token = current_list().await;
    let status = version_2.credential_status().expect("version 2");
    let outcome =
        check_credential_status(&reference, Some(&token), &jwks, &[], version_2.now, status);
    assert_eq!(outcome, StatusOutcome::Suspended);
    assert_eq!(status.decide(outcome), Err(VerificationError::Status));
}

fn audience_document(api_version: &str, credential_status: Option<Value>) -> Value {
    let evidence = fixture_evidence();
    let mut document = json!({
        "apiVersion": api_version,
        "kind": "EvidenceVerificationPolicy",
        "expectedAssuranceProfile": "evidence-grade",
        "issuedBy": evidence.issued_by,
        "providedBy": evidence.provided_by,
        "requirement": evidence.supports_requirement,
        "evidenceType": evidence.is_conformant_to,
        "purpose": evidence.purpose,
        "audience": evidence.audience,
        "configurationRevision": evidence.configuration_revision,
        "requestNonce": evidence.request_nonce,
        "expectedSubjects": [{"role": "subject", "binding": evidence.subjects[0].binding}],
        "expectedOutputs": [{"handle": "concept", "concept": "urn:example:concept", "required": true, "form": {"type": "boolean"}}],
        "maximumAssertionLifetimeSeconds": MAXIMUM_ASSERTION_LIFETIME_SECONDS,
        "revokedKeyIds": [],
    });
    if let Some(status) = credential_status {
        document["credentialStatus"] = status;
    }
    document
}

fn read_audience(document: Value) -> Result<EvidenceVerificationPolicy, String> {
    serde_json::from_value::<EvidenceVerificationPolicyDocument>(document)
        .map_err(|error| error.to_string())?
        .try_into_policy(now())
        .map_err(|error| error.to_string())
}

#[test]
fn a_version_2_document_states_its_credential_status_and_defaults_the_rest() {
    let defaulted =
        read_audience(audience_document(VERIFICATION_POLICY_API_VERSION_V2, None)).expect("reads");
    assert_eq!(
        defaulted.credential_status(),
        Some(&CredentialStatusPolicy::default())
    );
    let partial = read_audience(audience_document(
        VERIFICATION_POLICY_API_VERSION_V2,
        Some(json!({"whenUnavailable": "accept"})),
    ))
    .expect("reads");
    assert_eq!(partial.credential_status(), Some(&accepting()));
    let stated = read_audience(audience_document(
        VERIFICATION_POLICY_API_VERSION_V2,
        Some(json!({"whenUnavailable": "refuse", "maximumListBytes": 4_194_304})),
    ))
    .expect("reads");
    assert_eq!(
        stated
            .credential_status()
            .map(CredentialStatusPolicy::maximum_list_bytes),
        Some(4_194_304)
    );
    let version_1 =
        read_audience(audience_document(VERIFICATION_POLICY_API_VERSION, None)).expect("reads");
    assert_eq!(version_1.credential_status(), None);
}

#[test]
fn a_credential_status_outside_the_contract_is_refused() {
    for (name, api_version, status) in [
        (
            "version 1 states it",
            VERIFICATION_POLICY_API_VERSION,
            json!({}),
        ),
        (
            "zero bytes",
            VERIFICATION_POLICY_API_VERSION_V2,
            json!({"maximumListBytes": 0}),
        ),
        (
            "over 4 MiB",
            VERIFICATION_POLICY_API_VERSION_V2,
            json!({"maximumListBytes": 4_194_305}),
        ),
        (
            "unknown member",
            VERIFICATION_POLICY_API_VERSION_V2,
            json!({"cacheSeconds": 60}),
        ),
        (
            "unknown choice",
            VERIFICATION_POLICY_API_VERSION_V2,
            json!({"whenUnavailable": "valid"}),
        ),
    ] {
        assert!(
            read_audience(audience_document(api_version, Some(status))).is_err(),
            "{name}"
        );
    }
    assert!(read_audience(audience_document(
        "id.registrystack.org/formats/evidence/verification-policy/v3",
        None
    ))
    .is_err());

    // A document built in code is held to the same rule.
    let mut document = holder_bound_policy_document();
    document.credential_status = Some(CredentialStatusDocument::default());
    assert_eq!(
        document.clone().try_into_policy(now()).err(),
        Some(PolicyBoundsError::CredentialStatusVersion)
    );
    document.api_version = HolderBoundPolicyApiVersion::V2;
    document.credential_status = Some(CredentialStatusDocument {
        when_unavailable: WhenUnavailable::Accept,
        maximum_list_bytes: 0,
    });
    assert_eq!(
        document.try_into_policy(now()).err(),
        Some(PolicyBoundsError::MaximumListBytes(0))
    );
    assert_eq!(
        CredentialStatusPolicy::new(WhenUnavailable::Refuse, 0),
        Err(StatusPolicyError::TokenBytes)
    );
}

#[test]
fn a_version_2_document_round_trips_through_its_wire_form() {
    let document: EvidenceVerificationPolicyDocument = serde_json::from_value(audience_document(
        VERIFICATION_POLICY_API_VERSION_V2,
        Some(json!({"whenUnavailable": "accept", "maximumListBytes": 2048})),
    ))
    .expect("reads");
    let written = serde_json::to_value(&document).expect("writes");
    assert_eq!(written["apiVersion"], VERIFICATION_POLICY_API_VERSION_V2);
    assert_eq!(
        written["credentialStatus"],
        json!({"whenUnavailable": "accept", "maximumListBytes": 2048})
    );
    // A version 1 document writes no credentialStatus member at all.
    let version_1: EvidenceVerificationPolicyDocument =
        serde_json::from_value(audience_document(VERIFICATION_POLICY_API_VERSION, None))
            .expect("reads");
    let written = serde_json::to_value(&version_1).expect("writes");
    assert!(written.get("credentialStatus").is_none());
}

/// The bounds enforced here are the version 2 contracts', and the one-year
/// assertion lifetime cap is the same constant under both versions.
#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "reads a published contract to assert on it; it reads no operator configuration"
)]
fn the_enforced_version_2_bounds_are_the_contract_bounds() {
    for contract in [
        include_bytes!("../../../../products/evidence/contracts/verification-policy-v2.schema.yaml")
            .as_slice(),
        include_bytes!(
            "../../../../products/evidence/contracts/holder-bound-verification-policy-v2.schema.yaml"
        )
        .as_slice(),
    ] {
        let contract: serde_norway::Value =
            serde_norway::from_slice(contract).expect("the contract is YAML");
        let properties = &contract["properties"];
        let status = &properties["credentialStatus"]["properties"];
        let number = |value: &serde_norway::Value| -> u64 {
            serde_norway::from_value(value.clone()).expect("the contract states a number")
        };
        assert_eq!(number(&status["maximumListBytes"]["minimum"]), 1);
        assert_eq!(
            number(&status["maximumListBytes"]["maximum"]),
            CredentialStatusPolicy::MAXIMUM_LIST_BYTES_LIMIT
        );
        assert_eq!(
            number(&status["maximumListBytes"]["default"]),
            CredentialStatusPolicy::DEFAULT_MAXIMUM_LIST_BYTES
        );
        assert_eq!(
            number(&properties["maximumAssertionLifetimeSeconds"]["maximum"]),
            MAXIMUM_ASSERTION_LIFETIME_SECONDS
        );
        let api_version: String =
            serde_norway::from_value(properties["apiVersion"]["const"].clone())
                .expect("the contract states its apiVersion");
        assert!(
            [VERIFICATION_POLICY_API_VERSION_V2, HOLDER_BOUND_POLICY_API_VERSION_V2]
                .contains(&api_version.as_str())
        );
    }
}
