#![cfg(unix)]

//! Proof that this client and a real Evidence deployment agree.
//!
//! Every case here drives the actual runtime over loopback HTTP: the real
//! bundle loader, the real authenticator, the real authorization and selector
//! path, the real signer, and the real problem contract. The client's own
//! request types, discovery types, and problem parser are asserted against that
//! runtime rather than against a stub of this crate's making, so a disagreement
//! about a member name, a media type, a status code, or a policy field fails
//! here.
//!
//! The deployment is the tracked synthetic acceptance fixture, rewritten for the
//! local assurance profile. An externally driven runtime has to use the public
//! `initialize` seam, which builds the deployed authenticator and therefore
//! requires a loopback token issuer, which only the local profile permits.
//! Nothing in the fixture names a source product.
//!
//! Most cases are their own token issuer: the suite publishes a key set and signs
//! the credentials it presents. Fast credential-acquisition cases use a strict
//! OAuth protocol fixture to isolate acquisition, caching, and refusal. An
//! ignored exact gate repeats the complete request against the installed pinned
//! stock issuer.

use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use p256::{ecdsa::SigningKey, elliptic_curve::Generate as _};
use registry_evidence::{runtime::EvidenceRuntime, server};
use registry_evidence_client::{
    AssuranceProfile, AudienceScopedRequest, BearerToken, ConceptForm, DefinitionCardinality,
    DefinitionKind, EvidenceClient, EvidenceClientConfig, EvidenceClientError,
    EvidenceDefinitionsDocument, EvidenceRequestSpec, EvidenceResponseFormat, OAuthErrorCode,
    PeerPolicy, PrivateKeyJwt, PrivateKeyJwtConfig, PublicValue, SelectorField, SelectorValue,
    SelectorValueOrigin, StaticToken, SubjectContinuity, SubjectExpectations, SubjectRequest,
    TokenError, TokenProvider, TransportKind, VerificationError, VerifiedAudienceScopedEvidence,
    EVIDENCE_DEFINITIONS_SCHEMA_V1,
};
use registry_platform_crypto::{sign, verify, PrivateJwk, PublicJwk};
use registry_platform_httputil::{
    ExchangeAuthorization, ExchangeContext, FirstPartyAssertionSource,
};
use registry_platform_testing::ReservedPort;
use registry_thunderid_tooling::{
    container::Session,
    description::{
        Action, ExchangeIssuer, MachineClient, Resource, ResourceServer, Role, SessionIdentity,
        TokenExchangeClient,
    },
    local::{self, TypedLocalClient},
    render,
    version::ThunderIdPin,
};
use serde_json::{json, Value};
use url::Url;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, Request as WiremockRequest, ResponseTemplate,
};

/// Vocabulary the tracked acceptance fixture publishes.
const TOKEN_AUDIENCE: &str = "urn:registry:evidence:fixture";
const CONFIGURED_TAG: &str = "fixture-agency";
const REQUIREMENT: &str = "urn:example:fixture:requirement:adult-status:v1";
const FIXTURE_SIGNING_KEY_ID: &str = "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo";

/// Vocabulary this suite chooses.
const RELYING_AUDIENCE: &str = "https://relying.invalid/procedure";
const PRINCIPAL: &str = "client-suite-principal";
const AUTH_KEY_ID: &str = "client-suite-auth-key";
const SOURCE_BEARER: &str = "source-bearer-canary";

/// The registered client the acquisition cases authenticate as, the key it
/// signs its assertions with, and the key the authorization server signs the
/// credentials it issues with.
const CLIENT_ID: &str = "client-suite-relying-party";
const TASK_CLIENT_ID: &str = "evidence-task-agent";
const CLIENT_KEY_ID: &str = "client-suite-client-key";
const ES256_CLIENT_KEY_ID: &str = "client-suite-client-key-es256";
const TASK_CLIENT_KEY_ID: &str = "evidence-task-agent-key";
const TASK_CLIENT_AGENT_ID: &str = "0197aaaa-0000-7000-8000-0000000000a1";
const TASK_CLIENT_ROLE_ID: &str = "0197aaaa-0000-7000-8000-0000000000c1";
const TASK_AUTHORITY_RESOURCE_ID: &str = "0197aaaa-0000-7000-8000-0000000000b1";
const TASK_AUTHORITY_ISSUER_ID: &str = "0197aaaa-0000-7000-8000-0000000000d1";
/// A second assertion authority the same exchange client is also registered
/// against at the authorization server. Stock ThunderID 1.0.1 has no per-client
/// issuer restriction, so the client may exchange either authority's assertion;
/// the resource server's own pairing is what separates them.
const UNPAIRED_AUTHORITY_ISSUER_ID: &str = "0197aaaa-0000-7000-8000-0000000000d2";
const TASK_BOOTSTRAP_RESOURCE: &str = "urn:registry:evidence:fixture:task-authority";
const TASK_BOOTSTRAP_SCOPE: &str = "grants:assert";

/// The shortest access token lifetime the authorization server accepts. The
/// refresh margin case needs a margin wider than a whole credential's life.
const ISSUED_TOKEN_LIFETIME_SECONDS: i64 = 60;

/// Prefix the runtime gives every published subject binding.
const BINDING_PREFIX: &str = "urn:evidence:subject:v1_";

/// The requirement states a validity of exactly one day. The verifier refuses an
/// assertion whose lifetime exceeds the policy's own maximum, and the comparison
/// is strict, so the exact configured validity is an accepted policy.
const MAXIMUM_ASSERTION_LIFETIME_SECONDS: u64 = 86_400;
const CLOCK_SKEW_SECONDS: u64 = 30;

/// A source answer that resolves to exactly one record.
fn resolved_source_answer() -> Value {
    json!({"total": 1, "date_of_birth": "2000-01-01"})
}

/// A source answer that resolves to no record. The public contract collapses
/// this with ambiguity and with a missing fact into one unavailable answer.
fn unresolved_source_answer() -> Value {
    json!({"total": 0})
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// The first exchange has no binding to pin, so it adopts the one the response
/// carries; the second pins what the first exposed. This is the whole documented
/// workflow, against a deployment that computes bindings with a secret the
/// relying party never holds.
#[tokio::test]
async fn first_use_acceptance_then_pinning_completes_two_verified_exchanges() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let first = client.prepare(spec(
            &definitions,
            "first-use",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let accepted = client.request_and_verify(&first).await?;

        let pinned = accepted.pinned_subject_expectations();
        let second = client.prepare(spec(
            &definitions,
            "first-use",
            SubjectExpectations::Pinned(pinned.clone()),
        ))?;
        let repinned = client.request_and_verify(&second).await?;
        Ok((
            accepted,
            pinned,
            repinned,
            first.request_nonce().to_owned(),
            second.request_nonce().to_owned(),
        ))
    }
    .await;
    let (accepted, pinned, repinned, first_nonce, second_nonce) =
        proof.expect("the deployment answers and the response verifies");

    let evidence = accepted.evidence();
    assert_eq!(evidence.assurance_profile, AssuranceProfile::Local);
    assert_eq!(evidence.supports_requirement, REQUIREMENT);
    assert_eq!(evidence.audience, Some(RELYING_AUDIENCE.to_owned()));
    assert_eq!(evidence.request_nonce, Some(first_nonce.clone()));
    assert_eq!(evidence.subjects.len(), 1);
    assert_eq!(evidence.subjects[0].role, "subject");
    assert!(
        evidence.subjects[0].binding.starts_with(BINDING_PREFIX),
        "the published binding uses the versioned prefix"
    );
    assert_eq!(evidence.supported_values.len(), 1);
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );
    assert!(
        accepted.trace_id().is_some_and(|trace_id| {
            trace_id.len() == 32
                && trace_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }),
        "the exchange carries a canonical trace identifier"
    );

    // Persisting the accepted bindings and pinning them is what turns the next
    // answer about another subject into a verification failure.
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].role, "subject");
    assert_eq!(pinned[0].binding, evidence.subjects[0].binding);
    assert_eq!(
        repinned.evidence().request_nonce,
        Some(second_nonce.clone())
    );
    assert_eq!(
        repinned.evidence().subjects[0].binding,
        evidence.subjects[0].binding,
        "the same subject keeps the same binding across exchanges"
    );
    assert_ne!(
        first_nonce, second_nonce,
        "each prepared request is its own"
    );
}

/// The property pinning exists for: once a binding is pinned, an assertion about
/// another subject is refused even though it is correctly signed, correctly
/// scoped, and answers this exact request.
#[tokio::test]
async fn a_pinned_binding_refuses_an_assertion_about_another_subject() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let request = client.prepare(spec(
            &definitions,
            "known-subject",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let known = client.request_and_verify(&request).await?;

        // The same request shape, a different subject, and the first subject's
        // binding pinned.
        let other = client.prepare(spec(
            &definitions,
            "other-subject",
            SubjectExpectations::Pinned(known.pinned_subject_expectations()),
        ))?;
        Ok((
            known.pinned_subject_expectations(),
            client.request_and_verify(&other).await,
        ))
    }
    .await;
    let (pinned, refusal) = proof.expect("both exchanges reach the deployment");

    assert_eq!(
        refusal.expect_err("the pinned expectation refuses the other subject"),
        EvidenceClientError::Verification(VerificationError::Policy),
    );
    assert!(pinned[0].binding.starts_with(BINDING_PREFIX));
}

/// Discovery is authoring input, and these are the client's own closed types
/// reading it. A runtime that renamed a member, changed a case convention, or
/// published a shape outside the closed set would fail to deserialize.
#[tokio::test]
async fn discovery_publishes_shapes_this_client_parses_exactly() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());
    let definitions = client
        .discover()
        .await
        .expect("the deployment publishes the requester's definitions");

    assert_eq!(definitions.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);
    assert_eq!(definitions.assurance_profile, AssuranceProfile::Local);
    assert_eq!(definitions.definitions.len(), 1);

    let definition = definitions
        .definition(REQUIREMENT)
        .expect("the requester is entitled to the fixture requirement");
    // The revision is published per definition, because that is the scope an
    // assertion for one requirement carries.
    assert!(definition.configuration_revision.starts_with("sha256:"));
    assert_eq!(definition.configuration_revision.len(), 71);
    assert_eq!(definition.kind, DefinitionKind::Criterion);
    assert_eq!(definition.purpose, "fixture-eligibility");
    assert_eq!(definition.subjects.len(), 1);
    assert_eq!(
        definition.subjects[0].cardinality,
        DefinitionCardinality::One
    );
    assert_eq!(
        definition.subjects[0].selector.value_origin,
        SelectorValueOrigin::Request
    );
    assert!(
        !definition.subjects[0].selector.fields.is_empty(),
        "a request-origin selector publishes its fields"
    );
    assert_eq!(definition.concepts.len(), 1);
    assert_eq!(
        definition.concepts[0].form,
        registry_evidence_client::definitions::DefinitionConceptForm::Scalar(ConceptForm::Boolean)
    );
    assert!(
        definition.concepts[0].scalar_expected_output().is_some(),
        "a boolean concept yields a scalar expectation"
    );
}

/// The published key set is discovery, not a trust anchor: this proves the
/// fetched document is the deployment's own, which is what makes an out-of-band
/// review of it meaningful. Verification still uses only the pinned set.
#[tokio::test]
async fn the_published_key_set_is_the_deployments_own() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());
    let published = client
        .fetch_jwks()
        .await
        .expect("the deployment publishes its verification keys");

    assert_eq!(&published, deployment.runtime.jwks());
    assert_eq!(published.keys.len(), 1);
    let published_key: PublicJwk =
        serde_json::from_value(published.keys[0].clone()).expect("the published key parses");
    let thumbprint = published_key.jkt().expect("the thumbprint computes");
    assert_eq!(published_key.kid.as_deref(), Some(thumbprint.as_str()));
    assert_eq!(
        published.keys[0].get("d"),
        None,
        "the published key set carries no private material"
    );
}

/// A credential the issuer did not sign is refused, and the refusal names only
/// the closed public code.
#[tokio::test]
async fn a_tampered_credential_is_refused_without_detail() {
    let deployment = start(resolved_source_answer()).await;
    let mut tampered = deployment.token();
    let last = tampered.pop().expect("the credential has a signature");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let client = deployment.client(&tampered);

    let error = client
        .discover()
        .await
        .expect_err("a credential that fails signature verification is refused");
    let EvidenceClientError::Denied {
        status,
        code,
        trace_id,
        retry_after_seconds,
    } = error
    else {
        panic!("the refusal maps onto the denied failure");
    };
    assert_eq!(status, 401);
    assert_eq!(code, "auth.invalid-credential");
    assert!(trace_id.is_some_and(|trace_id| !trace_id.is_empty()));
    assert_eq!(retry_after_seconds, None);
}

/// A valid credential the deployment does not entitle is refused at the request
/// endpoint. Discovery answers it, with nothing in it.
#[tokio::test]
async fn a_credential_without_the_configured_tag_is_refused() {
    let deployment = start(resolved_source_answer()).await;
    let entitled = deployment.client(&deployment.token());
    let unentitled = deployment.client(&deployment.token_with_tags(&["other-agency"]));

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = entitled.discover().await?;
        let visible = unentitled.discover().await?;
        let prepared = unentitled.prepare(spec(
            &definitions,
            "unentitled",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok((visible, unentitled.request_and_verify(&prepared).await))
    }
    .await;
    let (visible, refusal) = proof.expect("both callers authenticate");

    assert!(
        visible.definitions.is_empty(),
        "discovery lists only what the caller may invoke"
    );
    let EvidenceClientError::Denied { status, code, .. } =
        refusal.expect_err("an unentitled caller cannot request evidence")
    else {
        panic!("the refusal maps onto the denied failure");
    };
    assert_eq!(status, 403);
    assert_eq!(code, "evidence.denied");
}

/// The unavailable answer is its own failure, distinct from a refusal, and it
/// must not be read as a statement about the subject.
#[tokio::test]
async fn a_request_the_deployment_cannot_answer_reports_no_evidence() {
    let deployment = start(unresolved_source_answer()).await;
    let client = deployment.client(&deployment.token());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let prepared = client.prepare(spec(
            &definitions,
            "unresolved",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok(client.request_and_verify(&prepared).await)
    }
    .await;
    let refusal = proof.expect("the deployment answers");

    let EvidenceClientError::NotAvailable { trace_id } =
        refusal.expect_err("an unresolved request produces no evidence")
    else {
        panic!("the unavailable answer maps onto its own failure");
    };
    assert!(trace_id.is_some_and(|trace_id| !trace_id.is_empty()));
}

/// A nonce identifies exactly one request. A real signed response that verifies
/// against its own prepared request must not verify against another one, which
/// is why a retry has to be a fresh `prepare` rather than a resend.
#[tokio::test]
async fn a_response_cannot_verify_against_another_prepared_request() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let sent = client.prepare(spec(
            &definitions,
            "nonce-check",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let other = client.prepare(spec(
            &definitions,
            "nonce-check",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let response = client.send(&sent).await?;
        Ok((
            client.verify(&sent, &response),
            client.verify(&other, &response),
        ))
    }
    .await;
    let (own, foreign) = proof.expect("the deployment answers the request that was sent");

    own.expect("the response verifies against the request it answered");
    assert_eq!(
        foreign.expect_err("the response cannot answer a request it never saw"),
        EvidenceClientError::Verification(VerificationError::Policy),
    );
}

/// The same bytes that verify from the deployment are refused when they arrive
/// under a media type the response contract does not use. The real runtime
/// cannot emit that, so the replay comes from a stub; the bytes are the
/// runtime's own.
#[tokio::test]
async fn a_response_under_the_wrong_media_type_is_refused() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let prepared = client.prepare(spec(
            &definitions,
            "media-type",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let response = client.send(&prepared).await?;
        client.verify(&prepared, &response)?;

        let replay = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(response.body().to_vec(), "application/json"),
            )
            .mount(&replay)
            .await;
        let replayed = EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
            Url::parse(&replay.uri())?,
            Arc::new(StaticToken::new(deployment.token())?),
            deployment.runtime.jwks().clone(),
            Vec::new(),
        ))?;
        // A prepared request is good for one send, and the one above is spent,
        // so the replay leg carries its own. The media type is refused before
        // anything about the request is compared to anything in the response.
        let replayed_request = replayed.prepare(spec(
            &definitions,
            "media-type",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok(replayed.send(&replayed_request).await)
    }
    .await;
    let refusal = proof.expect("the deployment answers and the stub replays");

    let EvidenceClientError::Protocol { status, code, .. } =
        refusal.expect_err("a response outside the contract's media type is refused")
    else {
        panic!("a contract violation maps onto the protocol failure");
    };
    assert_eq!(status, 200);
    assert_eq!(code, None);
}

/// The response bound is the relying party's, enforced before the body is
/// parsed.
#[tokio::test]
async fn a_response_beyond_the_configured_bound_is_refused() {
    let deployment = start(resolved_source_answer()).await;
    let client = deployment.client(&deployment.token());
    let bounded = deployment.bounded_client(&deployment.token(), 64);

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let prepared = bounded.prepare(spec(
            &definitions,
            "bounded",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok(bounded.send(&prepared).await)
    }
    .await;
    let refusal = proof.expect("the deployment answers");

    assert_eq!(
        refusal.expect_err("a response past the bound is refused"),
        EvidenceClientError::Transport {
            kind: TransportKind::ResponseTooLarge
        },
    );
}

/// The whole chain, with no credential this suite signed: the provider proves who
/// it is to a protocol-faithful authorization endpoint with a signed assertion,
/// the endpoint issues an access token, and the deployment accepts that token
/// for an exchange whose response verifies.
#[tokio::test]
async fn an_acquired_credential_completes_a_verified_exchange() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    let client = deployment.client_using(issuer.provider());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let prepared = client.prepare(spec(
            &definitions,
            "acquired-credential",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok(client.request_and_verify(&prepared).await?)
    }
    .await;
    let accepted = proof.expect("the acquired credential is accepted and the response verifies");

    let evidence = accepted.evidence();
    assert_eq!(evidence.supports_requirement, REQUIREMENT);
    assert_eq!(evidence.supported_values.len(), 1);
    assert_eq!(
        evidence.supported_values[0].value,
        PublicValue::Boolean(true)
    );
    // The audience is the one the authorization server registered for this
    // client, not one the request could choose: the deployment compares the two
    // and refuses a mismatch. Reaching a verified response therefore proves the
    // acquired credential carried the registered identity.
    assert_eq!(evidence.audience, Some(RELYING_AUDIENCE.to_owned()));
    assert_eq!(evidence.subjects.len(), 1);
    assert!(evidence.subjects[0].binding.starts_with(BINDING_PREFIX));
}

/// A profile owns only application configuration while public service metadata
/// closes the rest of the request. The in-memory key is the secret-manager seam:
/// no client key is copied into the profile written for this exchange.
#[tokio::test]
async fn a_local_profile_completes_first_use_then_matches_the_opaque_receipt() {
    let issuer = start_token_issuer().await;
    let deployment =
        start_trusting_with_request_burst(resolved_source_answer(), Some(&issuer.origin), 100)
            .await;
    let profile_directory = tempfile::tempdir().expect("create an owner-only profile directory");
    fs::set_permissions(profile_directory.path(), fs::Permissions::from_mode(0o700))
        .expect("the profile directory is owner-only");
    let profile_path = profile_directory.path().join("client.json");
    fs::write(
        &profile_path,
        serde_json::to_vec_pretty(&json!({
            "apiVersion": "id.registrystack.org/formats/evidence/client-profile/v1",
            "kind": "EvidenceClientProfile",
            "baseUrl": deployment.base_url.as_str().trim_end_matches('/'),
            "clientId": CLIENT_ID,
            "privateKey": {"type": "file", "path": "unused-by-in-memory-key.jwk"},
            "trust": {"type": "local-loopback-discovery"},
            "contracts": {"type": "published"},
            "oauth": {"clientAssertionAudience": issuer.origin},
            "verification": {
                "maximumAssertionLifetimeSeconds": MAXIMUM_ASSERTION_LIFETIME_SECONDS,
                "clockSkewSeconds": CLOCK_SKEW_SECONDS
            }
        }))
        .expect("the profile serializes"),
    )
    .expect("write the owner-only profile");
    fs::set_permissions(&profile_path, fs::Permissions::from_mode(0o600))
        .expect("the profile is owner-only");

    let client = EvidenceClient::from_profile_path_with_key(
        &profile_path,
        issuer.client_key.clone(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("the local profile and in-memory registered key configure the client");
    let request = || {
        AudienceScopedRequest::new(
            "adult-status",
            std::collections::BTreeMap::from([
                (
                    "given_name".to_owned(),
                    SelectorValue::from("synthetic-reader"),
                ),
                (
                    "family_name".to_owned(),
                    SelectorValue::from("synthetic-reader"),
                ),
                ("birth_date".to_owned(), SelectorValue::from("2000-01-01")),
            ]),
        )
    };

    let (first, concurrent_first) =
        tokio::join!(client.request(request()), client.request(request()));
    let first = first.expect("the profile-driven first use obtains and verifies an assertion");
    let concurrent_first = concurrent_first
        .expect("a concurrent profile-driven request obtains and verifies an assertion");
    let (first_artifact, first_nonce, receipt) = match first {
        VerifiedAudienceScopedEvidence::Assertion(verified) => {
            assert!(
                !verified.assertion_bytes().is_empty(),
                "the exact JWS bytes are retained"
            );
            let artifact: Value = serde_json::from_slice(verified.assertion_bytes())
                .expect("the retained response is flattened JWS JSON");
            assert!(artifact["protected"].is_string());
            assert!(artifact["payload"].is_string());
            assert!(artifact["signature"].is_string());
            let retained = registry_evidence_client::RetainedEvidenceVerification::from_slice(
                &serde_json::to_vec(verified.retained_verification()).unwrap(),
            )
            .expect("the progressive result retains a portable verification context");
            let replayed = retained
                .verify_as_of(verified.assertion_bytes(), Utc::now())
                .expect("the exact progressive JWS verifies offline");
            assert_eq!(
                replayed.evidence().request_nonce,
                verified.evidence().request_nonce
            );
            assert!(retained.verify_as_of(b"changed", Utc::now()).is_err());
            assert_eq!(verified.values().len(), 1);
            assert_eq!(
                verified.value().expect("one published output"),
                &PublicValue::Boolean(true)
            );
            assert!(
                verified.trace_id().is_some(),
                "the verified result carries the trace id"
            );
            let receipt = match verified.subject_continuity() {
                SubjectContinuity::FirstUse { receipt } => receipt.clone(),
                SubjectContinuity::Matched { .. } => panic!("the first result cannot be matched"),
            };
            (
                verified.assertion_bytes().to_vec(),
                verified.evidence().request_nonce.clone(),
                receipt,
            )
        }
        VerifiedAudienceScopedEvidence::Credential(_) => panic!("signed JWS is the default"),
    };
    match concurrent_first {
        VerifiedAudienceScopedEvidence::Assertion(verified) => {
            assert_ne!(verified.assertion_bytes(), first_artifact.as_slice());
            assert_ne!(verified.evidence().request_nonce, first_nonce);
            assert!(matches!(
                verified.subject_continuity(),
                SubjectContinuity::FirstUse { .. }
            ));
        }
        VerifiedAudienceScopedEvidence::Credential(_) => panic!("signed JWS is the default"),
    }

    let matched_jws = client
        .request(request().with_binding_receipt(receipt.clone()))
        .await
        .expect("the application-owned receipt pins the second request");
    match matched_jws {
        VerifiedAudienceScopedEvidence::Assertion(verified) => {
            assert_ne!(verified.assertion_bytes(), first_artifact.as_slice());
            assert_ne!(verified.evidence().request_nonce, first_nonce);
            assert!(matches!(
                verified.subject_continuity(),
                SubjectContinuity::Matched { .. }
            ));
        }
        VerifiedAudienceScopedEvidence::Credential(_) => panic!("signed JWS is the default"),
    }
    let matched_sd_jwt = client
        .request(
            request()
                .with_response_format(EvidenceResponseFormat::SdJwtVc)
                .with_binding_receipt(receipt),
        )
        .await
        .expect("the same request can return an audience-scoped credential");
    match matched_sd_jwt {
        VerifiedAudienceScopedEvidence::Credential(verified) => {
            assert!(!verified.credential().is_empty());
            let replayed = verified
                .retained_verification()
                .verify_as_of(verified.credential().as_bytes(), Utc::now())
                .expect("the exact progressive credential verifies offline");
            assert_eq!(
                replayed.evidence().request_nonce,
                verified.evidence().request_nonce
            );
            assert_eq!(verified.credential().split('.').count(), 3);
            assert_eq!(verified.values().len(), 1);
            assert_eq!(
                verified.value().expect("one published output"),
                &PublicValue::Boolean(true)
            );
            assert!(matches!(
                verified.subject_continuity(),
                SubjectContinuity::Matched { .. }
            ));
        }
        VerifiedAudienceScopedEvidence::Assertion(_) => panic!("the selected format is SD-JWT VC"),
    }
    assert_eq!(
        issuer.issued_credential_count(),
        1,
        "one cached client-credentials token carries concurrent and matched high-level requests"
    );

    let mut reviewed = serde_json::to_value(
        client
            .contracts_candidate()
            .await
            .expect("the authenticated deployment publishes a contract candidate"),
    )
    .expect("the candidate serializes");
    reviewed["definitions"][0]["configurationRevision"] =
        Value::String(format!("sha256:{}", "0".repeat(64)));
    let reviewed_path = profile_directory.path().join("reviewed-contracts.json");
    fs::write(
        &reviewed_path,
        serde_json::to_vec(&reviewed).expect("the reviewed catalog serializes"),
    )
    .expect("write the owner-owned reviewed catalog");
    fs::set_permissions(&reviewed_path, fs::Permissions::from_mode(0o600))
        .expect("the reviewed catalog is owner-only");
    let reviewed_profile_path = profile_directory.path().join("reviewed-client.json");
    fs::write(
        &reviewed_profile_path,
        serde_json::to_vec(&json!({
            "apiVersion": "id.registrystack.org/formats/evidence/client-profile/v1",
            "kind": "EvidenceClientProfile",
            "baseUrl": deployment.base_url.as_str().trim_end_matches('/'),
            "clientId": CLIENT_ID,
            "privateKey": {"type": "file", "path": "unused-by-in-memory-key.jwk"},
            "trust": {"type": "local-loopback-discovery"},
            "contracts": {"type": "reviewed", "file": "reviewed-contracts.json"},
            "oauth": {"clientAssertionAudience": issuer.origin},
            "verification": {
                "maximumAssertionLifetimeSeconds": MAXIMUM_ASSERTION_LIFETIME_SECONDS,
                "clockSkewSeconds": CLOCK_SKEW_SECONDS
            }
        }))
        .expect("the reviewed profile serializes"),
    )
    .expect("write the reviewed profile");
    fs::set_permissions(&reviewed_profile_path, fs::Permissions::from_mode(0o600))
        .expect("the reviewed profile is owner-only");
    let reviewed_client = EvidenceClient::from_profile_path_with_key(
        &reviewed_profile_path,
        issuer.client_key.clone(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("the reviewed profile configures the client");
    let fresh_candidate = reviewed_client
        .contracts_candidate()
        .await
        .expect("a reviewed profile can still fetch a fresh published candidate");
    assert_ne!(
        fresh_candidate.definitions[0].configuration_revision,
        format!("sha256:{}", "0".repeat(64)),
        "candidate fetching must not copy the already-reviewed catalog"
    );
    let definition = &fresh_candidate.definitions[0];
    let mut pinned_profile: Value =
        serde_json::from_slice(&fs::read(&profile_path).unwrap()).unwrap();
    pinned_profile["expected"] = json!({"definitions": {definition.handle.clone(): {
        "configurationRevision": definition.configuration_revision,
        "evidenceType": definition.evidence_type,
        "purpose": definition.purpose,
        "assuranceProfile": fresh_candidate.assurance_profile,
        "responseFormat": "signed-jws"
    }}});
    fs::write(&profile_path, serde_json::to_vec(&pinned_profile).unwrap()).unwrap();
    let pinned_client = EvidenceClient::from_profile_path_with_key(
        &profile_path,
        issuer.client_key.clone(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("a definition pin configures the client independently of service identity");
    pinned_client
        .request(request())
        .await
        .expect("the reviewed definition is accepted");
    pinned_profile["expected"]["definitions"][&definition.handle]["configurationRevision"] =
        json!(format!("sha256:{}", "0".repeat(64)));
    fs::write(&profile_path, serde_json::to_vec(&pinned_profile).unwrap()).unwrap();
    let drifted_client = EvidenceClient::from_profile_path_with_key(
        &profile_path,
        issuer.client_key.clone(),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("the older pin is valid configuration");
    assert!(
        matches!(
            drifted_client.request(request()).await,
            Err(EvidenceClientError::Configuration { .. })
        ),
        "definition drift fails before the Evidence response-verification stage"
    );
    let source_requests_before = deployment
        ._source
        .received_requests()
        .await
        .expect("the source request journal is available")
        .iter()
        .filter(|request| request.url.path() == "/v1/facts")
        .count();
    let reviewed_result = reviewed_client.request(request()).await;
    let Err(reviewed_error) = reviewed_result else {
        panic!("a reviewed revision cannot silently adopt a live revision");
    };
    let EvidenceClientError::Denied {
        status,
        code,
        trace_id,
        retry_after_seconds,
    } = reviewed_error
    else {
        panic!("a stale reviewed revision is denied before a response is produced");
    };
    assert_eq!(status, 403);
    assert_eq!(code, "evidence.denied");
    assert!(trace_id.is_some_and(|trace_id| !trace_id.is_empty()));
    assert_eq!(retry_after_seconds, None);
    assert_eq!(
        deployment
            ._source
            .received_requests()
            .await
            .expect("the source request journal is available")
            .iter()
            .filter(|request| request.url.path() == "/v1/facts")
            .count(),
        source_requests_before,
        "the stale independent revision is refused before source access"
    );
}

#[tokio::test]
async fn a_pinned_progressive_profile_exchanges_staff_context_before_verified_evidence() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    let candidate = serde_json::to_value(
        deployment
            .client_using(issuer.provider())
            .discover()
            .await
            .expect("the fixture publishes its reviewed candidate"),
    )
    .unwrap();
    let definition = &candidate["definitions"][0];
    let profile = registry_evidence_client::EvidenceClientProfile::from_slice(
        &serde_json::to_vec(&json!({
            "apiVersion": "id.registrystack.org/formats/evidence/client-profile/v1",
            "kind": "EvidenceClientProfile",
            "baseUrl": deployment.base_url.as_str().trim_end_matches('/'),
            "clientId": CLIENT_ID,
            "privateKey": {"type":"environment", "variable":"UNUSED_EXCHANGE_PROFILE_KEY"},
            "trust": {"type":"local-loopback-discovery"},
            "contracts": {"type":"published"},
            "oauth": {
                "clientAssertionAudience":issuer.origin,
                "resource":TOKEN_AUDIENCE,
                "scopes":["evidence:invoke"]
            },
            "expected": {"definitions": {"adult-status": {
                "configurationRevision":definition["configurationRevision"],
                "evidenceType":definition["evidenceType"],
                "purpose":definition["purpose"],
                "assuranceProfile":candidate["assuranceProfile"],
                "responseFormat":"signed-jws"
            }}}
        }))
        .unwrap(),
    )
    .expect("the profile pins the selected definition");
    let exchange = |resource: &str| {
        let provider = PrivateKeyJwt::new(
            PrivateKeyJwtConfig::new(
                issuer.token_endpoint.clone(),
                CLIENT_ID,
                issuer.client_key.clone(),
            )
            .with_audience(issuer.origin.clone())
            .with_resource(resource)
            .with_scopes(["evidence:invoke"]),
        )
        .unwrap();
        let context = ExchangeContext::first_party(
            "https://portal.example",
            "person-1",
            &issuer.origin,
            "verified-1",
            Utc::now().timestamp() + 120,
        )
        .unwrap();
        let attributes =
            json!({"registry_actor_kind":"human", "identity":{"person_reference":"person-1"}})
                .as_object()
                .unwrap()
                .clone();
        let source = FirstPartyAssertionSource::new(
            issuer.client_key.clone(),
            attributes,
            vec!["evidence:invoke".into()],
        )
        .unwrap();
        ExchangeAuthorization::first_party(provider, context, source).unwrap()
    };
    let request = || {
        AudienceScopedRequest::new(
            "adult-status",
            BTreeMap::from([
                (
                    "given_name".to_owned(),
                    SelectorValue::from("synthetic-reader"),
                ),
                (
                    "family_name".to_owned(),
                    SelectorValue::from("synthetic-reader"),
                ),
                ("birth_date".to_owned(), SelectorValue::from("2000-01-01")),
            ]),
        )
    };
    let before = issuer.issued_credential_count();
    let mut unpinned = profile.clone();
    unpinned.oauth.resource = None;
    unpinned.oauth.scopes = None;
    assert!(matches!(
        EvidenceClient::from_profile_with_authorization(
            unpinned,
            exchange(TOKEN_AUDIENCE),
            PeerPolicy::AcceptDevelopmentPeer,
        ),
        Err(EvidenceClientError::Configuration { .. })
    ));
    assert_eq!(issuer.issued_credential_count(), before);
    let mismatched = EvidenceClient::from_profile_with_authorization(
        profile.clone(),
        exchange("urn:registry:other"),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("the mismatch is checked against discovery, not guessed at construction");
    assert!(matches!(
        mismatched.request(request()).await,
        Err(EvidenceClientError::Configuration { .. })
    ));
    assert_eq!(
        issuer.issued_credential_count(),
        before,
        "a mismatched resource must fail before token acquisition"
    );

    let client = EvidenceClient::from_profile_with_authorization(
        profile,
        exchange(TOKEN_AUDIENCE),
        PeerPolicy::AcceptDevelopmentPeer,
    )
    .expect("the exchange-backed profile constructs");
    let verified = client
        .request(request())
        .await
        .expect("one exchanged credential carries a verified progressive request");
    let VerifiedAudienceScopedEvidence::Assertion(verified) = verified else {
        panic!("the profile pinned a signed JWS response");
    };
    assert_eq!(verified.value().unwrap(), &PublicValue::Boolean(true));
    let replay = verified
        .retained_verification()
        .verify_as_of(verified.assertion_bytes(), Utc::now())
        .expect("the exact signed bytes verify offline with their retained context");
    assert_eq!(
        replay.evidence().request_nonce,
        verified.evidence().request_nonce
    );
    assert_eq!(issuer.issued_credential_count(), before + 1);
}

/// A credential is acquired once and reused while it has life left. Two whole
/// exchanges are four requests, and every one of them presents the one credential
/// the authorization server issued.
#[tokio::test]
async fn a_cached_credential_serves_every_request_inside_its_window() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    let client = deployment.client_using(issuer.provider());

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let first = client.prepare(spec(
            &definitions,
            "cached-credential",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let accepted = client.request_and_verify(&first).await?;
        let again = client.discover().await?;
        let second = client.prepare(spec(
            &again,
            "cached-credential",
            SubjectExpectations::Pinned(accepted.pinned_subject_expectations()),
        ))?;
        client.request_and_verify(&second).await?;
        Ok(())
    }
    .await;
    proof.expect("both exchanges are accepted and verify");

    assert_eq!(
        issuer.issued_credential_count(),
        1,
        "four requests inside the cache window asked the authorization server once"
    );
}

/// A credential with less life left than the refresh margin is replaced rather
/// than presented, and the replacement is one the deployment accepts.
///
/// A margin wider than the issuer's whole token lifetime puts every credential
/// inside it as soon as it arrives, which is the state an expiring credential
/// reaches on its own. The boundary itself is driven against a movable clock in
/// the crate's own suite; what this proves is that acquiring again against a real
/// server yields a working credential rather than a stale or refused one.
#[tokio::test]
async fn a_credential_inside_the_refresh_margin_is_replaced() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    let provider = issuer.provider_with_refresh_margin(ISSUED_TOKEN_LIFETIME_SECONDS * 2);
    let client = deployment.client_using(Arc::clone(&provider) as Arc<dyn TokenProvider>);

    let proof: Result<_, Box<dyn Error>> = async {
        let first = provider.bearer_token().await?;
        let second = provider.bearer_token().await?;
        let definitions = client.discover().await?;
        let prepared = client.prepare(spec(
            &definitions,
            "refreshed-credential",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        let accepted = client.request_and_verify(&prepared).await?;
        Ok((first, second, accepted))
    }
    .await;
    let (first, second, accepted) =
        proof.expect("each acquisition is accepted and the last response verifies");

    // The issuer states a lifetime, so each acquisition is cached; the margin
    // configured above is twice that lifetime, so a cached credential is
    // already outside it the moment it lands. Two direct acquisitions, then
    // one for discovery and one for the request: every one of the four finds
    // the cache unusable and asks the server for its own.
    assert_eq!(issuer.issued_credential_count(), 4);
    assert_eq!(
        accepted.evidence().supports_requirement,
        REQUIREMENT,
        "the replacement credential is one the deployment accepts"
    );
    // Neither acquisition can be printed, which is what keeps a credential out of
    // a test log as much as out of a production one.
    assert_eq!(format!("{first:?}"), "BearerToken { .. }");
    assert_eq!(format!("{second:?}"), "BearerToken { .. }");
}

/// An ES256 client key authenticates against the test token endpoint and carries a
/// request all the way to a verified assertion.
///
/// An adopter may hold a P-256 key, so the client has to sign with what the key
/// states rather than one fixed algorithm. The pinned stock
/// issuer acceptance below repeats that algorithm negotiation with the installed
/// server.
#[tokio::test]
async fn an_es256_client_key_authenticates_and_carries_a_request() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    let client =
        deployment.client_using(issuer.provider_signing_with(issuer.es256_client_key.clone()));

    let proof: Result<_, Box<dyn Error>> = async {
        let definitions = client.discover().await?;
        let prepared = client.prepare(spec(
            &definitions,
            "es256-client-key",
            SubjectExpectations::AcceptFirstUse,
        ))?;
        Ok(client.request_and_verify(&prepared).await?)
    }
    .await;
    let accepted = proof.expect("the ES256 client authenticates and the response verifies");

    assert_eq!(
        accepted.evidence().supports_requirement,
        REQUIREMENT,
        "the deployment accepted the credential the ES256 assertion bought"
    );
    // One acquisition covers both discovery and the request: the credential the
    // ES256 assertion bought is cached and still inside its window for the
    // second. That it is one rather than none is what says the server
    // authenticated this key at all.
    assert_eq!(issuer.issued_credential_count(), 1);
}

/// A client whose key the authorization server never registered acquires
/// nothing, and the failure is the registered OAuth code. The fixture's release
/// counter remains zero; it does not observe the Evidence deployment's own
/// request count, only that `discover` returns the token failure first.
#[tokio::test]
async fn an_unregistered_client_key_is_refused_without_detail() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    // The registered key identifier over key material the server has never seen,
    // so the assertion is refused on its signature rather than for naming a key
    // the server cannot find.
    let unregistered = generate_key(CLIENT_KEY_ID);
    let client = deployment.client_using(issuer.provider_signing_with(unregistered));

    let refusal = client
        .discover()
        .await
        .expect_err("a client the server cannot authenticate acquires no credential");

    assert_eq!(
        refusal,
        EvidenceClientError::Token(TokenError::Refused {
            code: OAuthErrorCode::InvalidClient
        }),
    );
    assert_eq!(
        refusal.to_string(),
        "the authorization server declined to issue a token: invalid_client",
        "the refusal reports the registered code and nothing else"
    );
    assert_eq!(issuer.issued_credential_count(), 0);
}

/// An RFC 8707 target refusal crosses the Evidence client boundary as its
/// closed code, while the issuer's description and all Evidence-side effects
/// stay behind the failed token exchange.
#[tokio::test]
async fn an_invalid_target_refusal_stops_before_evidence_or_source_effects() {
    let issuer = start_token_issuer().await;
    let deployment = start_trusting(resolved_source_answer(), Some(&issuer.origin)).await;
    issuer.refuse_token_for_invalid_target().await;
    let client = deployment.client_using(issuer.provider());
    let audit_before = fs::read(&deployment.audit_path).expect("the audit is readable");
    let source_requests_before = deployment
        ._source
        .received_requests()
        .await
        .expect("the source request journal is available")
        .len();

    let refusal = client
        .discover()
        .await
        .expect_err("an invalid resource acquires no credential");

    assert_eq!(
        refusal,
        EvidenceClientError::Token(TokenError::Refused {
            code: OAuthErrorCode::InvalidTarget
        }),
    );
    let rendered = refusal.to_string();
    assert_eq!(
        rendered,
        "the authorization server declined to issue a token: invalid_target"
    );
    assert!(!rendered.contains("canary"), "{rendered}");
    assert_eq!(issuer.issued_credential_count(), 0);
    assert_eq!(
        deployment
            ._source
            .received_requests()
            .await
            .expect("the source request journal is available")
            .len(),
        source_requests_before,
        "the token refusal stops before source access"
    );
    assert_eq!(
        fs::read(&deployment.audit_path).expect("the audit remains readable"),
        audit_before,
        "the token refusal stops before Evidence handles or releases data"
    );
}

// ---------------------------------------------------------------------------
// Request specifications
// ---------------------------------------------------------------------------

/// Build a request specification from the deployment's own definitions
/// document.
///
/// Everything except the audience and the subject expectations comes from the
/// published definition, which is what a relying party reads once while
/// authoring its procedure. The audience is the relying party's own registered
/// identifier, which the deployment takes from the authenticated caller.
fn spec(
    definitions: &EvidenceDefinitionsDocument,
    subject_label: &str,
    subject_expectations: SubjectExpectations,
) -> EvidenceRequestSpec {
    spec_for(
        definitions,
        REQUIREMENT,
        subject_label,
        subject_expectations,
    )
}

fn spec_for(
    definitions: &EvidenceDefinitionsDocument,
    requirement: &str,
    subject_label: &str,
    subject_expectations: SubjectExpectations,
) -> EvidenceRequestSpec {
    let definition = definitions
        .definition(requirement)
        .expect("the requester is entitled to the fixture requirement");
    EvidenceRequestSpec {
        response_format: registry_evidence_client::EvidenceResponseFormat::SignedJws,
        requirement: definition.requirement.clone(),
        purpose: definition.purpose.clone(),
        audience: RELYING_AUDIENCE.to_owned(),
        evidence_type: definition.evidence_type.clone(),
        issued_by: definitions.issued_by.clone(),
        provided_by: definitions.provided_by.clone(),
        configuration_revision: definition.configuration_revision.clone(),
        expected_assurance_profile: definitions.assurance_profile,
        subjects: definition
            .subjects
            .iter()
            .map(|subject| SubjectRequest {
                role: subject.role.clone(),
                selector_profile: subject.selector.profile.clone(),
                selector_values: Some(
                    subject
                        .selector
                        .fields
                        .iter()
                        .map(|field| {
                            (
                                field.name().to_owned(),
                                selector_value(field, subject_label),
                            )
                        })
                        .collect(),
                ),
            })
            .collect(),
        holder_keys: Vec::new(),
        expected_outputs: definition
            .concepts
            .iter()
            .map(|concept| {
                concept
                    .scalar_expected_output()
                    .expect("the fixture publishes one scalar concept")
            })
            .collect(),
        maximum_assertion_lifetime_seconds: MAXIMUM_ASSERTION_LIFETIME_SECONDS,
        clock_skew_seconds: CLOCK_SKEW_SECONDS,
        subject_expectations,
    }
}

/// A synthetic value for one published selector field.
///
/// Selector values are the relying party's own lookup input. The fixed source in
/// this suite answers on method and path alone, so only the published field
/// metadata constrains them, and two different labels name two different
/// subjects to the deployment.
fn selector_value(field: &SelectorField, subject_label: &str) -> SelectorValue {
    match field {
        SelectorField::String {
            name,
            minimum_bytes,
            maximum_bytes,
        } => {
            let value = format!("synthetic-{subject_label}");
            let length = u64::try_from(value.len()).expect("the value length fits");
            assert!(
                (*minimum_bytes..=*maximum_bytes).contains(&length),
                "the synthetic value for {name} is within the published bounds"
            );
            SelectorValue::from(value)
        }
        SelectorField::Date { .. } => SelectorValue::from("2000-01-01"),
        SelectorField::Uuid { .. } => SelectorValue::from("12345678-1234-1234-1234-123456789abc"),
        SelectorField::Integer { minimum, .. } => SelectorValue::from(*minimum),
        SelectorField::Boolean { .. } => SelectorValue::from(true),
        SelectorField::ControlledCode { name, .. } => {
            panic!("the fixture selector profile publishes no controlled code field: {name}")
        }
    }
}

// ---------------------------------------------------------------------------
// Shared loopback harness
// ---------------------------------------------------------------------------

/// Ask a spawned service to stop and abandon its task.
///
/// A drop cannot await the graceful stop, so the task is aborted rather than
/// joined. Taking the shutdown sender is what makes this safe to call from a
/// `Drop` impl more than once.
fn stop_service(
    shutdown: &mut Option<tokio::sync::oneshot::Sender<()>>,
    server: &tokio::task::JoinHandle<std::io::Result<()>>,
) {
    if let Some(shutdown) = shutdown.take() {
        let _ = shutdown.send(());
    }
    server.abort();
}

// ---------------------------------------------------------------------------
// The deployment harness
// ---------------------------------------------------------------------------

/// One real Evidence deployment, serving on loopback for the life of one test.
struct Deployment {
    /// Both the token issuer's key source and the deployment's fixed source.
    /// One server keeps the issuer on the canonical loopback origin the local
    /// assurance profile requires, and its uri is that origin.
    _source: MockServer,
    issuer: String,
    auth_key: PrivateJwk,
    base_url: Url,
    runtime: Arc<EvidenceRuntime>,
    bundle_root: PathBuf,
    audit_path: PathBuf,
    runtime_path: PathBuf,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    /// The port of `base_url`, held for as long as the server runs.
    _reserved: ReservedPort,
    /// Held so the deployment on disk outlives the runtime that reads it.
    _directory: tempfile::TempDir,
}

impl Deployment {
    /// A client pinned to this deployment's published verification keys.
    ///
    /// Pinning the runtime's own key set is the out-of-band review this suite
    /// stands in for: the keys are taken from the runtime object, not from the
    /// response being verified.
    fn client(&self, access_token: &str) -> EvidenceClient {
        self.build_client(access_token, None)
    }

    /// The same client under a smaller response bound.
    fn bounded_client(&self, access_token: &str, maximum_response_bytes: u64) -> EvidenceClient {
        self.build_client(access_token, Some(maximum_response_bytes))
    }

    /// A client that acquires its credential from a provider rather than
    /// presenting one this suite signed.
    fn client_using(&self, token_provider: Arc<dyn TokenProvider>) -> EvidenceClient {
        EvidenceClient::new(EvidenceClientConfig::new(
            self.base_url.clone(),
            token_provider,
            self.runtime.jwks().clone(),
            Vec::new(),
            PeerPolicy::AcceptDevelopmentPeer,
        ))
        .expect("the client configuration is usable")
    }

    fn build_client(
        &self,
        access_token: &str,
        maximum_response_bytes: Option<u64>,
    ) -> EvidenceClient {
        let mut config = EvidenceClientConfig::new(
            self.base_url.clone(),
            Arc::new(StaticToken::new(access_token).expect("the credential is header-safe")),
            self.runtime.jwks().clone(),
            Vec::new(),
            PeerPolicy::AcceptDevelopmentPeer,
        );
        if let Some(maximum_response_bytes) = maximum_response_bytes {
            config = config.with_maximum_response_bytes(maximum_response_bytes);
        }
        EvidenceClient::new(config).expect("the client configuration is usable")
    }

    /// A credential the deployment entitles.
    fn token(&self) -> String {
        self.token_with_tags(&[CONFIGURED_TAG])
    }

    /// A credential this suite signed, carrying the requester tags given.
    ///
    /// The deployment accepts it only where the suite is the issuer it trusts. A
    /// deployment pointed at an external authorization server publishes a key set
    /// this key is not in, so its credentials come from that server instead.
    fn token_with_tags(&self, requester_tags: &[&str]) -> String {
        let now = Utc::now().timestamp();
        let claims = json!({
            "iss": self.issuer,
            "aud": TOKEN_AUDIENCE,
            "sub": PRINCIPAL,
            "client_id": CLIENT_ID,
            "scope": "evidence:invoke",
            "iat": now - 1,
            "exp": now + 60,
            "registry_actor_kind": "service",
            "evidence_tags": requester_tags,
            "evidence_audience": RELYING_AUDIENCE,
        });
        let header = json!({"alg": "EdDSA", "kid": AUTH_KEY_ID, "typ": "at+jwt"});
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("the header serializes")),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("the claims serialize")),
        );
        let signature = sign(signing_input.as_bytes(), &self.auth_key).expect("the issuer signs");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        // The temporary deployment the abandoned task reads is removed below,
        // and the process ends with the test binary.
        stop_service(&mut self.shutdown, &self.server);
        // The runtime requires an immutable deployment, so the staged tree was
        // sealed. Restoring write permission is what lets the temporary
        // directory be removed; a failure here leaves a directory behind for
        // the test host to reclaim, and a drop has nowhere to report it.
        let _ = fs::set_permissions(&self.runtime_path, fs::Permissions::from_mode(0o644));
        unseal(&self.bundle_root);
    }
}

#[tokio::test]
async fn the_default_client_refuses_the_development_deployment() {
    let deployment = start(resolved_source_answer()).await;
    let client = EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
        deployment.base_url.clone(),
        Arc::new(StaticToken::new(deployment.token()).unwrap()),
        deployment.runtime.jwks().clone(),
        Vec::new(),
    ))
    .unwrap();

    assert!(matches!(
        client.discover().await,
        Err(EvidenceClientError::DevelopmentPeer)
    ));
}

/// Stage, seal, load, and serve one deployment whose fixed source answers with
/// `source_answer`, trusting this suite as its token issuer.
async fn start(source_answer: Value) -> Deployment {
    start_trusting(source_answer, None).await
}

/// The same deployment, trusting the token issuer at `external_issuer` when one
/// is named.
///
/// Without one the suite publishes its own key set beside the fixed source and
/// signs the credentials it presents. With one, the deployment fetches keys from
/// that origin and only credentials that server issued are accepted.
async fn start_trusting(source_answer: Value, external_issuer: Option<&str>) -> Deployment {
    start_trusting_with_request_burst_and_jwks(source_answer, external_issuer, None, 10).await
}

/// Start a deployment with an explicit request burst ceiling.
///
/// The progressive profile journey deliberately performs several authenticated
/// metadata and assertion exchanges against one deployment. Giving that test a
/// larger budget keeps its final contract-drift assertion independent of the
/// runtime scheduler while every ordinary deployment retains the fixture limit.
async fn start_trusting_with_request_burst(
    source_answer: Value,
    external_issuer: Option<&str>,
    request_burst: u32,
) -> Deployment {
    start_trusting_with_request_burst_and_jwks(source_answer, external_issuer, None, request_burst)
        .await
}

async fn start_trusting_with_request_burst_and_jwks(
    source_answer: Value,
    external_issuer: Option<&str>,
    external_jwks_uri: Option<&str>,
    request_burst: u32,
) -> Deployment {
    start_trusting_with_request_burst_jwks_and_task_authority(
        source_answer,
        external_issuer,
        external_jwks_uri,
        request_burst,
        None,
        None,
        |root| copy_tree(&fixture_root(), root),
    )
    .await
}

async fn start_task_grant_deployment(
    source_answer: Value,
    issuer: &StockTokenIssuer,
    authority: &SyntheticAssertionAuthority,
    request_burst: u32,
) -> Deployment {
    start_task_grant_deployment_pairing(
        source_answer,
        issuer,
        authority,
        request_burst,
        Some(authority.issuer()),
    )
    .await
}

/// The same task-grant deployment, naming the one assertion authority the
/// exchange client's tokens may have been minted from, or none. A deployment
/// that names none refuses every exchanged token.
///
/// The pairing is an authentication rule over every request this deployment
/// answers, separate from the requirement's own source-issuer rule.
async fn start_task_grant_deployment_pairing(
    source_answer: Value,
    issuer: &StockTokenIssuer,
    authority: &SyntheticAssertionAuthority,
    request_burst: u32,
    paired_authority: Option<&str>,
) -> Deployment {
    let jwks_uri = issuer.jwks_uri();
    start_trusting_with_request_burst_jwks_and_task_authority(
        source_answer,
        Some(&issuer.origin),
        Some(&jwks_uri),
        request_burst,
        Some(authority.issuer()),
        paired_authority,
        |root| copy_tree(&fixture_root(), root),
    )
    .await
}

async fn start_trusting_with_request_burst_jwks_and_task_authority(
    source_answer: Value,
    external_issuer: Option<&str>,
    external_jwks_uri: Option<&str>,
    request_burst: u32,
    task_authority: Option<&str>,
    paired_authority: Option<&str>,
    stage: fn(&Path),
) -> Deployment {
    let source = MockServer::start().await;
    let auth_key = generate_key(AUTH_KEY_ID);
    let issuer = match external_issuer {
        Some(origin) => origin.to_owned(),
        None => {
            // The issuer's key set and the fixed source share this origin. Under
            // the local assurance profile the authentication issuer must be a
            // canonical loopback HTTP origin, which is exactly what a wiremock
            // server publishes.
            Mock::given(method("GET"))
                .and(path("/.well-known/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"keys": [auth_key.public()]})),
                )
                .mount(&source)
                .await;
            source.uri()
        }
    };
    let issuer_jwks_uri = external_jwks_uri
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{issuer}/.well-known/jwks.json"));

    // Matched on method and path only. The request the adapter builds is the
    // runtime's own contract, proven by the runtime's suite; re-pinning it here
    // would test the fixture rather than this client.
    Mock::given(method("POST"))
        .and(path("/v1/facts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(source_answer))
        .mount(&source)
        .await;

    // The deployment names its port before the service binds it, so the port
    // stays reserved for as long as the deployment lives.
    let reserved = ReservedPort::new();
    let port = reserved.port();

    let directory = tempfile::tempdir().expect("temporary deployment root");
    let bundle_root = directory.path().join("bundle");
    let secret_root = directory.path().join("secrets");
    let runtime_path = directory.path().join("runtime.yaml");
    let audit_path = directory.path().join("audit.jsonl");
    fs::create_dir(&bundle_root).expect("create the bundle root");
    fs::create_dir(&secret_root).expect("create the secret root");
    fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
        .expect("the secret root is owner-only");
    stage(&bundle_root);
    let (signing_key, signing_public) = service_key();
    let signing_key_id = signing_public
        .kid
        .as_deref()
        .expect("the service key has a thumbprint");
    rewrite_for_local_profile(
        &bundle_root,
        &source.uri(),
        &issuer,
        &issuer_jwks_uri,
        &format!("http://127.0.0.1:{port}"),
        signing_key_id,
    );
    if let Some(task_authority) = task_authority {
        rewrite_for_task_grant_profile(&bundle_root, task_authority);
    }
    if let Some(paired_authority) = paired_authority {
        rewrite_for_assertion_issuer_pairing(&bundle_root, paired_authority);
    }
    rewrite_request_burst(&bundle_root, request_burst);
    fs::remove_file(
        bundle_root
            .join("public-keys")
            .join(format!("{FIXTURE_SIGNING_KEY_ID}.jwk.json")),
    )
    .expect("remove the tracked fixture public key");
    fs::write(
        bundle_root
            .join("public-keys")
            .join(format!("{signing_key_id}.jwk.json")),
        serde_json::to_vec(&signing_public).expect("the public key serializes"),
    )
    .expect("write the staged Evidence public key");

    write_secret(
        &secret_root,
        "audit-hash-key",
        "audit-hash-secret-canary-32-bytes-minimum",
    );
    write_secret(
        &secret_root,
        "subject-binding-key",
        "subject-binding-secret-canary-32-bytes-minimum",
    );
    write_secret(&secret_root, "signing-key", &signing_key);
    write_secret(&secret_root, "source-a-token", SOURCE_BEARER);
    fs::write(
        &runtime_path,
        runtime_document(port, &bundle_root, &secret_root, &audit_path, &source.uri()),
    )
    .expect("write the runtime configuration");
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o444))
        .expect("the runtime configuration is immutable");
    refresh_package_envelope(&bundle_root);
    seal(&bundle_root);

    let runtime = Arc::new(
        EvidenceRuntime::initialize(
            &runtime_path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .await
        .expect("the staged local deployment initializes"),
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let served = Arc::clone(&runtime);
    let server = tokio::spawn(async move {
        server::serve(served, async {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let mut deployment = Deployment {
        _source: source,
        issuer,
        auth_key,
        base_url: Url::parse(&format!("http://127.0.0.1:{port}")).expect("the base URL parses"),
        runtime,
        bundle_root,
        audit_path,
        runtime_path,
        shutdown: Some(shutdown_tx),
        server,
        _reserved: reserved,
        _directory: directory,
    };
    await_readiness(
        "the deployment",
        deployment
            .base_url
            .join("ready")
            .expect("the readiness URL resolves"),
        &mut deployment.server,
    )
    .await;
    deployment
}

fn rewrite_request_burst(bundle_root: &Path, request_burst: u32) {
    let configuration_path = bundle_root.join("evidence.yaml");
    let mut document =
        fs::read_to_string(&configuration_path).expect("the staged configuration is readable");
    replace_exact(
        &mut document,
        "burstPerPrincipal: 10",
        &format!("burstPerPrincipal: {request_burst}"),
        1,
    );
    fs::write(&configuration_path, document).expect("the request burst is written");
}

/// Wait until the service reports itself ready, or fail with the reason it did
/// not.
async fn await_readiness(
    label: &str,
    ready: Url,
    server: &mut tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let probe = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .expect("the readiness probe client builds");
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            tokio::select! {
                biased;

                result = &mut *server => match result {
                    Ok(Ok(())) => panic!("{label} stopped before it reported readiness"),
                    Ok(Err(error)) => {
                        panic!("{label} stopped before it reported readiness: {error}")
                    }
                    Err(error) => {
                        panic!("{label} task stopped before it reported readiness: {error}")
                    }
                },
                response = probe.get(ready.clone()).send() => {
                    if response.is_ok_and(|response| response.status().is_success()) {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} reports readiness"));
}

// ---------------------------------------------------------------------------
// The token issuer harness
// ---------------------------------------------------------------------------

/// A small protocol fixture for fast client cache and refusal cases. Exact
/// compatibility with the maintained issuer is covered by the ignored stock
/// issuer acceptance below.
struct TokenIssuer {
    origin: String,
    token_endpoint: Url,
    client_key: PrivateJwk,
    es256_client_key: PrivateJwk,
    issued: Arc<AtomicUsize>,
    _server: MockServer,
}

impl TokenIssuer {
    /// A provider authenticating as the registered client with its own key.
    fn provider(&self) -> Arc<dyn TokenProvider> {
        self.build_provider(self.client_key.clone(), None)
    }

    /// The same provider, treating this much of a credential's life as spent.
    fn provider_with_refresh_margin(&self, seconds: i64) -> Arc<PrivateKeyJwt> {
        self.build_provider(self.client_key.clone(), Some(seconds))
    }

    /// The same provider, signing with the key given instead of the registered
    /// one.
    fn provider_signing_with(&self, client_key: PrivateJwk) -> Arc<dyn TokenProvider> {
        self.build_provider(client_key, None)
    }

    fn build_provider(
        &self,
        client_key: PrivateJwk,
        refresh_margin_seconds: Option<i64>,
    ) -> Arc<PrivateKeyJwt> {
        let mut config =
            PrivateKeyJwtConfig::new(self.token_endpoint.clone(), CLIENT_ID, client_key)
                .with_audience(self.origin.clone())
                .with_resource(TOKEN_AUDIENCE)
                .with_scopes(["evidence:invoke".to_owned()]);
        if let Some(seconds) = refresh_margin_seconds {
            config = config.with_refresh_margin_seconds(seconds);
        }
        Arc::new(PrivateKeyJwt::new(config).expect("the provider configuration is usable"))
    }

    fn issued_credential_count(&self) -> usize {
        self.issued.load(Ordering::SeqCst)
    }

    /// Override the ordinary token responder with one exact RFC 8707 refusal.
    async fn refuse_token_for_invalid_target(&self) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": "invalid_target",
                "error_description": "canary target diagnostic"
            })))
            .with_priority(1)
            .expect(1)
            .mount(&self._server)
            .await;
    }
}

#[derive(Clone)]
struct ClientCredentialsResponder {
    origin: String,
    client_keys: BTreeMap<String, PublicJwk>,
    signing_key: PrivateJwk,
    issued: Arc<AtomicUsize>,
}

impl ClientCredentialsResponder {
    fn invalid_client() -> ResponseTemplate {
        ResponseTemplate::new(401).set_body_json(json!({"error":"invalid_client"}))
    }

    fn assertion_is_valid(&self, request: &WiremockRequest) -> bool {
        let form = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect::<HashMap<_, _>>();
        let exchange = form.get("grant_type").map(String::as_str)
            == Some("urn:ietf:params:oauth:grant-type:token-exchange");
        if !exchange && form.get("grant_type").map(String::as_str) != Some("client_credentials")
            || form.get("client_assertion_type").map(String::as_str)
                != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
            || !matches!(
                form.get("resource").map(String::as_str),
                None | Some(TOKEN_AUDIENCE)
            )
            || !matches!(
                form.get("scope").map(String::as_str),
                None | Some("evidence:invoke")
            )
        {
            return false;
        }
        if exchange {
            let Some(subject) = form.get("subject_token") else {
                return false;
            };
            let Some(payload) = subject.split('.').nth(1) else {
                return false;
            };
            let Ok(claims): Result<Value, _> = URL_SAFE_NO_PAD
                .decode(payload)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .ok_or(())
            else {
                return false;
            };
            if claims["iss"] != "https://portal.example"
                || claims["sub"] != "person-1"
                || claims["aud"] != self.origin
                || claims["scope"] != "evidence:invoke"
                || claims["registry_actor_kind"] != "human"
                || form.get("subject_token_type").map(String::as_str)
                    != Some("urn:ietf:params:oauth:token-type:jwt")
                || form.get("requested_token_type").map(String::as_str)
                    != Some("urn:ietf:params:oauth:token-type:access_token")
            {
                return false;
            }
        }
        let Some(assertion) = form.get("client_assertion") else {
            return false;
        };
        let mut parts = assertion.split('.');
        let (Some(header_segment), Some(payload_segment), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(header): Result<Value, _> = URL_SAFE_NO_PAD
            .decode(header_segment)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(())
        else {
            return false;
        };
        // The fixture holds the client to the explicit type RFC 10070 section
        // 4 defines, so the suite proves what the client sends.
        if header["typ"] != "client-authentication+jwt" {
            return false;
        }
        let Some(key) = header["kid"]
            .as_str()
            .and_then(|kid| self.client_keys.get(kid))
        else {
            return false;
        };
        let Ok(signature) = URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        if verify(
            format!("{header_segment}.{payload_segment}").as_bytes(),
            &signature,
            key,
        )
        .is_err()
        {
            return false;
        }
        let Ok(claims): Result<Value, _> = URL_SAFE_NO_PAD
            .decode(payload_segment)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or(())
        else {
            return false;
        };
        let now = Utc::now().timestamp();
        // RFC 10070 section 4: the sole audience is this server's issuer
        // identifier, compared as a string.
        claims["iss"] == CLIENT_ID
            && claims["sub"] == CLIENT_ID
            && claims["aud"] == self.origin
            && claims["iat"].as_i64().is_some_and(|iat| iat <= now)
            && claims["exp"]
                .as_i64()
                .is_some_and(|exp| now < exp && exp <= now + 300)
            && claims["jti"]
                .as_str()
                .is_some_and(|jti| !jti.is_empty() && jti.len() <= 256)
    }

    fn access_token(&self) -> String {
        let now = Utc::now().timestamp();
        let header = json!({
            "alg":"ES256",
            "kid":self.signing_key.kid,
            "typ":"at+jwt",
        });
        let claims = json!({
            "iss":self.origin,
            "sub":PRINCIPAL,
            "client_id":CLIENT_ID,
            "aud":TOKEN_AUDIENCE,
            "iat":now,
            "exp":now + ISSUED_TOKEN_LIFETIME_SECONDS,
            "registry_actor_kind":"service",
            "evidence_tags":[CONFIGURED_TAG],
            "evidence_audience":RELYING_AUDIENCE,
            "scope":"evidence:invoke",
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header serializes")),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize")),
        );
        let signature =
            sign(input.as_bytes(), &self.signing_key).expect("the fixture issuer signs");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

impl wiremock::Respond for ClientCredentialsResponder {
    fn respond(&self, request: &WiremockRequest) -> ResponseTemplate {
        if !self.assertion_is_valid(request) {
            return Self::invalid_client();
        }
        let exchange = url::form_urlencoded::parse(&request.body).any(|(key, value)| {
            key == "grant_type" && value == "urn:ietf:params:oauth:grant-type:token-exchange"
        });
        self.issued.fetch_add(1, Ordering::SeqCst);
        let mut body = json!({
            "access_token":self.access_token(),
            "token_type":"Bearer",
            "expires_in":ISSUED_TOKEN_LIFETIME_SECONDS,
        });
        if exchange {
            body["scope"] = json!("evidence:invoke");
            body["issued_token_type"] = json!("urn:ietf:params:oauth:token-type:access_token");
        }
        ResponseTemplate::new(200).set_body_json(body)
    }
}

async fn start_token_issuer() -> TokenIssuer {
    let server = MockServer::start().await;
    let origin = server.uri();
    let token_endpoint = Url::parse(&format!("{origin}/token")).expect("token endpoint parses");
    let client_key = generate_key(CLIENT_KEY_ID);
    let es256_client_key = generate_es256_key(ES256_CLIENT_KEY_ID);
    let (issuer_signing_key, issuer_public_key) = service_key();
    let signing_key = PrivateJwk::parse(&issuer_signing_key).expect("issuer key parses");
    let issued = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys":[issuer_public_key]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer":origin,
            "token_endpoint":token_endpoint.as_str(),
            "grant_types_supported":["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
            "token_endpoint_auth_methods_supported":["private_key_jwt"],
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ClientCredentialsResponder {
            origin: origin.clone(),
            client_keys: BTreeMap::from([
                (CLIENT_KEY_ID.to_owned(), client_key.public()),
                (ES256_CLIENT_KEY_ID.to_owned(), es256_client_key.public()),
            ]),
            signing_key,
            issued: Arc::clone(&issued),
        })
        .mount(&server)
        .await;
    TokenIssuer {
        origin,
        token_endpoint,
        client_key,
        es256_client_key,
        issued,
        _server: server,
    }
}

/// A controlled assertion signer used only by the ignored stock-container gate.
///
/// The HTTP surface publishes generated public keys to the container. Grant
/// approval and revocation stay explicit test state: this fixture is not a
/// production authority implementation and is never presented as Casework.
struct SyntheticAssertionAuthority {
    issuer: String,
    key_id: String,
    signing_key: PrivateJwk,
    active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SyntheticAssertionAuthority {
    fn start() -> Self {
        Self::start_signing_with("synthetic-evidence-authority-key")
    }

    /// A second authority needs its own key identifier, because the
    /// authorization server resolves every registered connection's keys into
    /// one cache and two distinct signers must stay distinguishable in it.
    fn start_signing_with(key_id: &str) -> Self {
        let listener =
            TcpListener::bind(("0.0.0.0", 0)).expect("the synthetic authority JWKS listener binds");
        let port = listener
            .local_addr()
            .expect("the synthetic authority address is available")
            .port();
        listener
            .set_nonblocking(true)
            .expect("the synthetic authority listener is nonblocking");
        let issuer = format!("http://host.docker.internal:{port}/authority");
        let signing_key = generate_es256_key(key_id);
        let public_jwks = json!({"keys":[signing_key.public()]}).to_string();
        let active = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let running = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !running.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut request = [0u8; 4096];
                    let length = stream.read(&mut request).unwrap_or(0);
                    if String::from_utf8_lossy(&request[..length])
                        .starts_with("GET /authority/jwks ")
                    {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            public_jwks.len(),
                            public_jwks
                        );
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        Self {
            issuer,
            key_id: key_id.to_owned(),
            signing_key,
            active,
            stop,
            thread: Some(thread),
        }
    }

    fn issuer(&self) -> &str {
        &self.issuer
    }

    fn revoke(&self) {
        self.active.store(false, Ordering::SeqCst);
    }

    fn assertion(
        &self,
        token_issuer: &str,
        grant_id: &str,
        subject: &str,
        identity: Value,
        grant_expires_at: u64,
    ) -> Option<String> {
        if !self.active.load(Ordering::SeqCst) {
            return None;
        }
        let now = unix_seconds();
        let claims = json!({
            "iss": self.issuer,
            "aud": token_issuer,
            "sub": subject,
            "iat": now,
            "exp": (now + 60).min(grant_expires_at),
            "jti": grant_id,
            "scope": "evidence:invoke",
            "registry_actor_kind": "agent",
            "registry_grant_id": grant_id,
            "registry_approver": "h:synthetic-approver",
            "registry_grant_client": TASK_CLIENT_ID,
            "registry_grant_resource": TOKEN_AUDIENCE,
            "registry_purpose": "fixture-eligibility",
            "registry_grant_exp": grant_expires_at,
            "registry_grant_bounds": {"type":"evidence", "requirement":REQUIREMENT},
            "identity": identity,
            "evidence_tags": [CONFIGURED_TAG],
            "evidence_audience": RELYING_AUDIENCE,
        });
        let header = json!({
            "alg": "ES256",
            "kid": self.key_id,
            "typ": "JWT"
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let signature = sign(input.as_bytes(), &self.signing_key)
            .expect("the synthetic authority signs its assertion");
        Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

impl Drop for SyntheticAssertionAuthority {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the test clock is after the Unix epoch")
        .as_secs()
}

struct StockTokenIssuer {
    origin: String,
    token_endpoint: Url,
    client_key: PrivateJwk,
    task_client_key: Option<PrivateJwk>,
    label: String,
    id: String,
    port: u16,
    state_root: PathBuf,
    image: String,
    docker: PathBuf,
    _directory: tempfile::TempDir,
}

impl StockTokenIssuer {
    fn provider(&self) -> Arc<PrivateKeyJwt> {
        Arc::new(
            PrivateKeyJwt::new(
                PrivateKeyJwtConfig::new(
                    self.token_endpoint.clone(),
                    CLIENT_ID,
                    self.client_key.clone(),
                )
                .with_audience(self.origin.clone())
                .with_resource(TOKEN_AUDIENCE)
                .with_scopes(["evidence:invoke".to_owned()]),
            )
            .expect("the stock issuer provider is valid"),
        )
    }

    fn jwks_uri(&self) -> String {
        format!("{}/oauth2/jwks", self.origin)
    }

    fn task_provider(&self) -> Arc<PrivateKeyJwt> {
        Arc::new(
            PrivateKeyJwt::new(
                PrivateKeyJwtConfig::new(
                    self.token_endpoint.clone(),
                    TASK_CLIENT_ID,
                    self.task_client_key
                        .clone()
                        .expect("the task issuer carries its registered client key"),
                )
                .with_audience(self.origin.clone())
                .with_resource(TOKEN_AUDIENCE)
                .with_scopes(["evidence:invoke".to_owned()]),
            )
            .expect("the stock task exchange provider is valid"),
        )
    }

    fn task_bootstrap_provider(&self) -> Arc<PrivateKeyJwt> {
        Arc::new(
            PrivateKeyJwt::new(
                PrivateKeyJwtConfig::new(
                    self.token_endpoint.clone(),
                    TASK_CLIENT_ID,
                    self.task_client_key
                        .clone()
                        .expect("the task issuer carries its registered client key"),
                )
                .with_audience(self.origin.clone())
                .with_resource(TASK_BOOTSTRAP_RESOURCE)
                .with_scopes([TASK_BOOTSTRAP_SCOPE.to_owned()]),
            )
            .expect("the stock task bootstrap provider is valid"),
        )
    }
}

impl Drop for StockTokenIssuer {
    fn drop(&mut self) {
        let session = Session {
            label: &self.label,
            id: &self.id,
            port: self.port,
            state_root: &self.state_root,
            image: &self.image,
        };
        let _ = local::stop(&session, &self.docker);
    }
}

fn installed_or_env(variable: &str, binary: &str) -> PathBuf {
    if let Some(path) = std::env::var_os(variable) {
        return PathBuf::from(path);
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join(binary))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("set {variable} for the exact stock-issuer gate"))
}

fn start_stock_token_issuer() -> StockTokenIssuer {
    start_stock_token_issuer_with_authority(None)
}

fn start_stock_token_issuer_with_authority(authority_issuer: Option<&str>) -> StockTokenIssuer {
    let authority_issuers: Vec<&str> = authority_issuer.into_iter().collect();
    start_stock_token_issuer_with_authorities(&authority_issuers)
}

/// The connections this fixture may register, in the order the authorities are
/// supplied. Both carry institutional grant mapping, so the authorization
/// server lets the one registered exchange client present an assertion from
/// either of them and the pairing is left to the resource server.
const AUTHORITY_CONNECTIONS: [(&str, &str); 2] = [
    (TASK_AUTHORITY_ISSUER_ID, "Synthetic assertion authority"),
    (
        UNPAIRED_AUTHORITY_ISSUER_ID,
        "Unpaired synthetic assertion authority",
    ),
];

fn start_stock_token_issuer_with_authorities(authority_issuers: &[&str]) -> StockTokenIssuer {
    assert!(
        authority_issuers.len() <= AUTHORITY_CONNECTIONS.len(),
        "this fixture registers at most {} assertion authorities",
        AUTHORITY_CONNECTIONS.len()
    );
    let reservation = TcpListener::bind("127.0.0.1:0").expect("reserve stock issuer port");
    let port = reservation
        .local_addr()
        .expect("stock issuer address")
        .port();
    let origin = format!("http://127.0.0.1:{port}");
    let token_endpoint =
        Url::parse(&format!("{origin}/oauth2/token")).expect("stock issuer token endpoint parses");
    let directory = tempfile::tempdir().expect("private stock issuer state");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("stock issuer state is owner-only");
    let state_root = directory.path().join("issuer");
    let label = format!("evidence-client-{port}");
    let id = format!("evidence-client-session-{port}");
    let client_key = generate_es256_key(ES256_CLIENT_KEY_ID);
    let public_jwks = json!({"keys":[client_key.public()]}).to_string();
    let mut description = local::typed_local_description(
        SessionIdentity {
            label: label.clone(),
            id: id.clone(),
        },
        port,
        state_root.clone(),
        TOKEN_AUDIENCE.to_owned(),
        vec![TypedLocalClient {
            client_id: CLIENT_ID.to_owned(),
            public_jwks,
            claims: BTreeMap::from([
                ("registry_actor_kind".to_owned(), json!("service")),
                ("evidence_tags".to_owned(), json!([CONFIGURED_TAG])),
                ("evidence_audience".to_owned(), json!(RELYING_AUDIENCE)),
            ]),
            scopes: vec!["evidence:invoke".to_owned()],
            allow_human_fixture: false,
        }],
    )
    .expect("the stock issuer description is valid");
    let task_client_key = (!authority_issuers.is_empty()).then(|| {
        let key = generate_es256_key(TASK_CLIENT_KEY_ID);
        description.resource_servers.push(ResourceServer {
            id: TASK_AUTHORITY_RESOURCE_ID.to_owned(),
            name: "Synthetic task authority".to_owned(),
            identifier: TASK_BOOTSTRAP_RESOURCE.to_owned(),
            description: "Test-only assertion acquisition boundary".to_owned(),
            resources: vec![Resource {
                name: "grants".to_owned(),
                handle: "grants".to_owned(),
                parent: None,
                description: "Test-only grant assertion access".to_owned(),
                actions: vec![Action {
                    name: "assert".to_owned(),
                    handle: "assert".to_owned(),
                    description: "Request one approved assertion".to_owned(),
                }],
            }],
        });
        description.roles.push(Role {
            id: TASK_CLIENT_ROLE_ID.to_owned(),
            name: "Synthetic task bootstrap".to_owned(),
            description: "Assertion acquisition only".to_owned(),
            permissions: vec![(
                TASK_AUTHORITY_RESOURCE_ID.to_owned(),
                vec![TASK_BOOTSTRAP_SCOPE.to_owned()],
            )],
            assigned_agents: vec![TASK_CLIENT_AGENT_ID.to_owned()],
            assigned_users: vec![],
            assigned_applications: vec![],
        });
        description.machine_clients.push(MachineClient {
            agent_id: TASK_CLIENT_AGENT_ID.to_owned(),
            name: "Synthetic Evidence task agent".to_owned(),
            description: "Test-only institutional task client".to_owned(),
            client_id: TASK_CLIENT_ID.to_owned(),
            public_jwks: json!({"keys":[key.public()]}).to_string(),
            // These declare the native attribute names and types. On token
            // exchange ThunderID filters the signed assertion through the
            // userConfig allowlist; it does not substitute these static values.
            attributes: BTreeMap::from([
                ("evidence_tags".to_owned(), json!([CONFIGURED_TAG])),
                ("evidence_audience".to_owned(), json!(RELYING_AUDIENCE)),
            ]),
            token_attributes: vec!["evidence_tags".to_owned(), "evidence_audience".to_owned()],
            unit: None,
            access_token_lifetime_seconds: 300,
            token_exchange: Some(TokenExchangeClient {
                assertion_resource_server_id: TASK_AUTHORITY_RESOURCE_ID.to_owned(),
                assertion_scope: TASK_BOOTSTRAP_SCOPE.to_owned(),
                ordinary_resource_permissions: Vec::new(),
            }),
            identity_exchange_only: false,
        });
        for (authority_issuer, (id, name)) in authority_issuers.iter().zip(AUTHORITY_CONNECTIONS) {
            description.exchange_issuers.push(ExchangeIssuer {
                id: id.to_owned(),
                name: name.to_owned(),
                issuer: (*authority_issuer).to_owned(),
                jwks_endpoint: format!("{authority_issuer}/jwks"),
                mapping:
                    registry_thunderid_tooling::description::ExchangeMapping::InstitutionalGrant,
                // Institutional grant mapping projects no first-party claims,
                // so a connection names no clients here. Which authority each
                // client may present is a resource-server rule, not one this
                // description can carry.
                clients: vec![],
                token_attributes: BTreeMap::new(),
            });
        }
        key
    });
    description
        .validate()
        .expect("the stock issuer task exchange description is valid");
    render::render(&description).expect("the stock issuer resources render");
    let pin = ThunderIdPin::load().expect("the maintained stock issuer pin loads");
    let docker = installed_or_env("DOCKER_BIN", "docker");
    let session = Session {
        label: &label,
        id: &id,
        port,
        state_root: &state_root,
        image: &pin.image,
    };
    drop(reservation);
    local::start(&session, &docker, &mut || false).expect("the pinned stock issuer starts");
    StockTokenIssuer {
        origin,
        token_endpoint,
        client_key,
        task_client_key,
        label,
        id,
        port,
        state_root,
        image: pin.image,
        docker,
        _directory: directory,
    }
}

/// Stock-issuer acceptance for the Evidence authorization boundary. The
/// private-key-JWT client obtains a token from pinned ThunderID 1.0.1, then
/// carries an Evidence request through the real runtime and verifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exact gate: starts the pinned stock issuer and real Evidence runtime"]
async fn stock_issuer_token_carries_a_verified_evidence_request() {
    let issuer = tokio::task::spawn_blocking(start_stock_token_issuer)
        .await
        .expect("the stock issuer startup task completes");
    let jwks_uri = issuer.jwks_uri();
    let deployment = start_trusting_with_request_burst_and_jwks(
        resolved_source_answer(),
        Some(&issuer.origin),
        Some(&jwks_uri),
        10,
    )
    .await;
    let client = deployment.client_using(issuer.provider());
    let definitions = client
        .discover()
        .await
        .expect("the stock-issued token discovers Evidence definitions");
    let prepared = client
        .prepare(spec(
            &definitions,
            "stock-issuer",
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the stock-issuer request prepares");
    let accepted = client
        .request_and_verify(&prepared)
        .await
        .expect("the stock-issued token carries a verified request");
    assert_eq!(accepted.evidence().supports_requirement, REQUIREMENT);
}

/// The phase-one task matrix at the resource boundary. A generated test
/// authority signs assertions, pinned stock ThunderID 1.0.1 exchanges them,
/// and the real Evidence HTTP service enforces their immutable context.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "exact gate: starts the pinned stock issuer and real Evidence runtime"]
async fn stock_issuer_task_grants_are_subject_bound_at_the_evidence_boundary() {
    let authority = SyntheticAssertionAuthority::start();
    let authority_issuer = authority.issuer().to_owned();
    let issuer = tokio::task::spawn_blocking(move || {
        start_stock_token_issuer_with_authority(Some(&authority_issuer))
    })
    .await
    .expect("the stock task issuer startup task completes");
    let deployment =
        start_task_grant_deployment(resolved_source_answer(), &issuer, &authority, 40).await;
    let exchange = issuer.task_provider();
    let expires_at = unix_seconds() + 120;

    let first_assertion = authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000001",
            "institutional-agent",
            grant_identity("Amina", "Diallo", "2000-01-01"),
            expires_at,
        )
        .expect("the first task remains approved");
    let second_assertion = authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000002",
            "institutional-agent",
            grant_identity("Adaeze", "Okafor", "1990-07-11"),
            expires_at,
        )
        .expect("the second task remains approved");
    let (first_token, second_token) = tokio::join!(
        exchange.exchange(&first_assertion),
        exchange.exchange(&second_assertion),
    );
    let first_token = bearer_text(&first_token.expect("the first grant exchanges"));
    let second_token = bearer_text(&second_token.expect("the second grant exchanges"));
    assert_stock_task_context(&first_token, authority.issuer(), expires_at);
    assert_stock_task_context(&second_token, authority.issuer(), expires_at);
    let first_client = deployment.client(&first_token);
    let second_client = deployment.client(&second_token);
    let definitions = first_client
        .discover()
        .await
        .expect("the task grant discovers its bounded definition");
    let first_request = first_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the first grant request prepares");
    let second_request = second_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the second grant request prepares");
    let (first, second) = tokio::join!(
        first_client.request_and_verify(&first_request),
        second_client.request_and_verify(&second_request),
    );
    let first = first.expect("the first subject grant answers");
    let second = second.expect("the second subject grant answers");
    assert_ne!(
        first.evidence().subjects[0].binding,
        second.evidence().subjects[0].binding,
        "concurrent task grants for different people keep different subject bindings"
    );
    let distinct_subject_pseudonyms = released_grant_pseudonyms(&deployment.audit_path);
    assert_eq!(distinct_subject_pseudonyms.len(), 2);

    let same_identity = grant_identity("Amina", "Diallo", "2000-01-01");
    let equivalent_a = authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000003",
            "institutional-agent",
            same_identity.clone(),
            expires_at,
        )
        .expect("the first equivalent task remains approved");
    let equivalent_b = authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000004",
            "institutional-agent",
            same_identity,
            expires_at,
        )
        .expect("the second equivalent task remains approved");
    let (equivalent_a, equivalent_b) = tokio::join!(
        exchange.exchange(&equivalent_a),
        exchange.exchange(&equivalent_b),
    );
    let equivalent_a = bearer_text(&equivalent_a.expect("the first equivalent grant exchanges"));
    let equivalent_b = bearer_text(&equivalent_b.expect("the second equivalent grant exchanges"));
    let equivalent_a_client = deployment.client(&equivalent_a);
    let equivalent_b_client = deployment.client(&equivalent_b);
    let equivalent_a_request = equivalent_a_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the first equivalent request prepares");
    let equivalent_b_request = equivalent_b_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the second equivalent request prepares");
    let (equivalent_a_answer, equivalent_b_answer) = tokio::join!(
        equivalent_a_client.request_and_verify(&equivalent_a_request),
        equivalent_b_client.request_and_verify(&equivalent_b_request),
    );
    assert_eq!(
        equivalent_a_answer
            .expect("the first equivalent grant answers")
            .evidence()
            .subjects[0]
            .binding,
        equivalent_b_answer
            .expect("the second equivalent grant answers")
            .evidence()
            .subjects[0]
            .binding,
        "identical bounds may answer the same subject"
    );
    let all_grant_pseudonyms = released_grant_pseudonyms(&deployment.audit_path);
    assert_eq!(all_grant_pseudonyms.len(), 4);
    assert!(distinct_subject_pseudonyms.is_subset(&all_grant_pseudonyms));

    let ordinary_token = bearer_text(
        &issuer
            .provider()
            .bearer_token()
            .await
            .expect("the ordinary registered service obtains its token"),
    );
    let ordinary_client = deployment.client(&ordinary_token);
    let ordinary_request = ordinary_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the task-shaped request prepares independently of its credential");
    assert_denied(
        ordinary_client.request_and_verify(&ordinary_request).await,
        403,
        "evidence.denied",
    );

    let mut retargeted = serde_json::from_slice::<Value>(
        &deployment
            .client(&first_token)
            .prepare(grant_spec(
                &definitions,
                SubjectExpectations::AcceptFirstUse,
            ))
            .expect("the retarget baseline prepares")
            .request_json()
            .expect("the retarget baseline serializes"),
    )
    .expect("the request body parses");
    retargeted["subjects"][0]["selector"]["values"] = json!({
        "given_name":"Retargeted",
        "family_name":"Subject",
        "birth_date":"1980-01-01"
    });
    let retarget_response = registry_platform_httputil::reqwest_client()
        .post(
            deployment
                .base_url
                .join("v1/evidence")
                .expect("the Evidence endpoint resolves"),
        )
        .header("authorization", format!("Bearer {first_token}"))
        .header("accept", "application/jose+json")
        .header("content-type", "application/json")
        .json(&retargeted)
        .send()
        .await
        .expect("the body-retarget request reaches Evidence");
    assert_eq!(retarget_response.status(), 400);
    let retarget_problem: Value = retarget_response
        .json()
        .await
        .expect("the body-retarget refusal is JSON");
    assert_eq!(retarget_problem["code"], "request.selector-invalid");

    let short_deadline = unix_seconds() + 4;
    let short_assertion = authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000005",
            "institutional-agent",
            grant_identity("Binta", "Diallo", "1985-03-04"),
            short_deadline,
        )
        .expect("the short task remains approved before revocation");
    let short_token = bearer_text(
        &exchange
            .exchange(&short_assertion)
            .await
            .expect("the short grant exchanges"),
    );
    let reexchanged = bearer_text(
        &exchange
            .exchange(&short_token)
            .await
            .expect("the task token re-exchanges before its deadline"),
    );
    assert_eq!(
        jwt_payload(&reexchanged)["registry_grant_exp"],
        short_deadline,
        "re-exchange preserves the authority's immutable deadline"
    );
    authority.revoke();
    assert!(authority
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000006",
            "institutional-agent",
            grant_identity("New", "Subject", "1991-02-03"),
            unix_seconds() + 60,
        )
        .is_none());
    let window_client = deployment.client(&reexchanged);
    let window_request = window_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the retained-window request prepares");
    window_client
        .request_and_verify(&window_request)
        .await
        .expect("an already issued token remains readable inside its bounded window");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after_deadline = bearer_text(
        &exchange
            .exchange(&reexchanged)
            .await
            .expect("the stock issuer may re-exchange a still-live JWT after its grant deadline"),
    );
    assert_eq!(
        jwt_payload(&after_deadline)["registry_grant_exp"],
        short_deadline,
        "an exchange after the grant deadline still cannot extend authority"
    );
    let expired_client = deployment.client(&after_deadline);
    let expired_request = expired_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the expired-window request prepares");
    assert_denied(
        expired_client.request_and_verify(&expired_request).await,
        403,
        "evidence.denied",
    );

    let bootstrap = issuer.task_bootstrap_provider();
    let bootstrap_token = bearer_text(
        &bootstrap
            .bearer_token()
            .await
            .expect("the exchange-only client obtains its bootstrap token"),
    );
    assert!(
        jwt_payload(&bootstrap_token)
            .get("registry_grant_id")
            .is_none(),
        "bootstrap acquisition cannot manufacture a task grant"
    );
}

/// Stock-issuer acceptance for the per-client assertion-authority rule.
///
/// One registered exchange client is registered against two assertion
/// authorities, which is the topology stock ThunderID 1.0.1 offers: any client
/// holding the exchange grant may present any trusted authority's assertion,
/// and no per-client issuer restriction exists to say otherwise. The
/// authorization server mints both tokens here, so the whole difference in
/// outcome is the resource server's own pairing, applied at its authentication
/// boundary before any requirement is consulted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "exact gate: starts the pinned stock issuer and real Evidence runtime"]
async fn an_exchanged_token_carries_the_authority_its_client_is_paired_with() {
    let paired = SyntheticAssertionAuthority::start();
    let unpaired =
        SyntheticAssertionAuthority::start_signing_with("unpaired-evidence-authority-key");
    let registered = [paired.issuer().to_owned(), unpaired.issuer().to_owned()];
    let issuer = tokio::task::spawn_blocking(move || {
        start_stock_token_issuer_with_authorities(&[&registered[0], &registered[1]])
    })
    .await
    .expect("the stock task issuer startup task completes");

    let expires_at = unix_seconds() + 120;
    let exchange = issuer.task_provider();
    let identity = grant_identity("Amina", "Diallo", "2000-01-01");
    let paired_assertion = paired
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000011",
            "institutional-agent",
            identity.clone(),
            expires_at,
        )
        .expect("the paired authority's task remains approved");
    let unpaired_assertion = unpaired
        .assertion(
            &issuer.origin,
            "01980000-0000-7000-8000-000000000012",
            "institutional-agent",
            identity,
            expires_at,
        )
        .expect("the unpaired authority's task remains approved");
    let (paired_token, crossed_token) = tokio::join!(
        exchange.exchange(&paired_assertion),
        exchange.exchange(&unpaired_assertion),
    );
    let paired_token = bearer_text(&paired_token.expect("the paired authority's grant exchanges"));
    // The crossed exchange is the upstream gap this pairing exists for. One
    // client, two registered authorities, and the authorization server signs
    // whichever assertion it is handed.
    let crossed_token = bearer_text(
        &crossed_token.expect("stock token exchange accepts any registered authority's assertion"),
    );
    assert_eq!(
        jwt_payload(&paired_token)["registry_assertion_issuer"],
        paired.issuer(),
        "the exchanged token records the authority that signed its assertion"
    );
    assert_eq!(
        jwt_payload(&crossed_token)["registry_assertion_issuer"],
        unpaired.issuer(),
        "the crossed token records the authority it was actually minted from"
    );
    assert_eq!(
        jwt_payload(&crossed_token)["client_id"],
        TASK_CLIENT_ID,
        "the crossed token is the registered client's own, vouched for in full"
    );

    let bound = start_task_grant_deployment_pairing(
        resolved_source_answer(),
        &issuer,
        &paired,
        10,
        Some(paired.issuer()),
    )
    .await;
    let crosswise = start_task_grant_deployment_pairing(
        resolved_source_answer(),
        &issuer,
        &paired,
        10,
        Some(unpaired.issuer()),
    )
    .await;
    let undeclared =
        start_task_grant_deployment_pairing(resolved_source_answer(), &issuer, &paired, 10, None)
            .await;

    let paired_client = bound.client(&paired_token);
    let definitions = paired_client
        .discover()
        .await
        .expect("the paired grant discovers its bounded definition");
    let paired_request = paired_client
        .prepare(grant_spec(
            &definitions,
            SubjectExpectations::AcceptFirstUse,
        ))
        .expect("the paired request prepares");
    paired_client
        .request_and_verify(&paired_request)
        .await
        .expect("the paired authority's grant answers");

    // Where the client is paired with the other authority, the crossed token is
    // an ordinary admitted credential: the trusted issuer signed it and its
    // client is allowed, so it authenticates in full and reaches this
    // deployment's own policy. What keeps it from an answer there is the
    // requirement's source-issuer rule, which each requirement carries
    // separately.
    let crosswise_client = crosswise.client(&crossed_token);
    let crosswise_definitions = crosswise_client
        .discover()
        .await
        .expect("a deployment paired with the other authority authenticates the crossed token");
    assert!(
        crosswise_definitions.definition(REQUIREMENT).is_none(),
        "the requirement's own source-issuer rule is what withholds it there"
    );

    // A deployment that declares no pairing refuses every exchanged token, even
    // one from the authority its requirement names.
    assert_denied(
        undeclared.client(&paired_token).discover().await,
        401,
        "auth.invalid-credential",
    );

    // With the pairing the same token is refused as a credential, so it reaches
    // no requirement and nothing of this deployment's shape is disclosed to it.
    let crossed_client = bound.client(&crossed_token);
    assert_denied(
        crossed_client.discover().await,
        401,
        "auth.invalid-credential",
    );

    // A token carrying no assertion authority at all is untouched by the rule,
    // which is what keeps an ordinary client-credentials caller working.
    let ordinary_token = bearer_text(
        &issuer
            .provider()
            .bearer_token()
            .await
            .expect("the ordinary registered service obtains its token"),
    );
    assert!(
        jwt_payload(&ordinary_token)
            .get("registry_assertion_issuer")
            .is_none(),
        "a client-credentials token names no assertion authority"
    );
    bound
        .client(&ordinary_token)
        .discover()
        .await
        .expect("the pairing leaves a token that claims no authority alone");
}

fn bearer_text(token: &BearerToken) -> String {
    token
        .authorization_header_value()
        .to_str()
        .expect("a bearer credential is visible ASCII")
        .strip_prefix("Bearer ")
        .expect("the shared wrapper emits the Bearer scheme")
        .to_owned()
}

fn jwt_payload(token: &str) -> Value {
    let payload = token
        .split('.')
        .nth(1)
        .expect("the stock issuer returns a compact JWT");
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload)
            .expect("the stock token payload is base64url"),
    )
    .expect("the stock token payload is JSON")
}

fn assert_stock_task_context(token: &str, authority_issuer: &str, grant_expires_at: u64) {
    let claims = jwt_payload(token);
    assert!(
        claims["aud"] == TOKEN_AUDIENCE,
        "the exchanged token has the Evidence audience"
    );
    assert!(
        claims["client_id"] == TASK_CLIENT_ID,
        "the exchanged token retains the verified client"
    );
    assert!(
        claims["registry_actor_kind"] == "agent",
        "the exchanged token retains the agent kind"
    );
    assert!(
        claims["registry_grant_client"] == TASK_CLIENT_ID,
        "the exchanged token retains the original grant client"
    );
    assert!(
        claims["registry_approver"] == "h:synthetic-approver",
        "the exchanged token retains the pseudonymous approver"
    );
    assert!(
        claims["registry_grant_resource"] == TOKEN_AUDIENCE,
        "the exchanged token retains the original grant resource"
    );
    assert!(
        claims["registry_grant_source_issuer"] == authority_issuer,
        "the exchanged token uses verified issuer provenance"
    );
    assert!(
        claims["registry_grant_exp"] == grant_expires_at,
        "the exchanged token retains the grant deadline"
    );
    assert!(
        claims["evidence_tags"] == json!([CONFIGURED_TAG]),
        "the exchanged token retains requester tags"
    );
    assert!(
        claims["evidence_audience"] == RELYING_AUDIENCE,
        "the exchanged token retains the relying-party audience"
    );
}

fn grant_identity(given_name: &str, family_name: &str, birth_date: &str) -> Value {
    json!({
        "given_name": given_name,
        "family_name": family_name,
        "birth_date": birth_date,
    })
}

fn grant_spec(
    definitions: &EvidenceDefinitionsDocument,
    subject_expectations: SubjectExpectations,
) -> EvidenceRequestSpec {
    let mut spec = spec(definitions, "unused-grant-selector", subject_expectations);
    for subject in &mut spec.subjects {
        subject.selector_values = None;
    }
    spec
}

fn assert_denied<T>(
    result: Result<T, EvidenceClientError>,
    expected_status: u16,
    expected_code: &str,
) {
    let (status, code) = match result {
        Err(EvidenceClientError::Denied { status, code, .. }) => (status, code),
        Err(other) => panic!("the refusal maps onto the denied failure, got {other}"),
        Ok(_) => panic!("the bounded task request is refused"),
    };
    assert_eq!(status, expected_status);
    assert_eq!(code, expected_code);
}

fn released_grant_pseudonyms(path: &Path) -> std::collections::BTreeSet<String> {
    fs::read_to_string(path)
        .expect("the durable task audit is readable")
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| event["record"]["phase"] == "disclosure-release")
        .filter_map(|event| {
            event
                .pointer("/record/authority/grantPseudonym")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/fixtures/acceptance/adult-status")
}

/// Point the staged bundle at this test's source and token issuer, and lower it
/// to the local assurance profile.
///
/// The local profile is what permits a loopback token issuer. Every other
/// security decision in the bundle, including authentication, authorization,
/// selector validation, subject binding, signing, and audit, is unchanged.
fn rewrite_for_local_profile(
    bundle_root: &Path,
    source_origin: &str,
    issuer_origin: &str,
    issuer_jwks_uri: &str,
    public_origin: &str,
    signing_key_id: &str,
) {
    let configuration_path = bundle_root.join("evidence.yaml");
    let mut document =
        fs::read_to_string(&configuration_path).expect("the staged configuration is readable");
    replace_exact(
        &mut document,
        "assuranceProfile: evidence-grade",
        "assuranceProfile: local",
        1,
    );
    replace_exact(
        &mut document,
        "baseUrl: https://source.invalid",
        &format!("baseUrl: {source_origin}"),
        1,
    );
    replace_exact(
        &mut document,
        "publicOrigin: https://evidence.invalid",
        &format!("publicOrigin: {public_origin}"),
        1,
    );
    replace_exact(
        &mut document,
        "issuer: https://identity.invalid",
        &format!("issuer: {issuer_origin}"),
        1,
    );
    replace_exact(
        &mut document,
        "audience: evidence-fixture",
        &format!("audience: {TOKEN_AUDIENCE}"),
        1,
    );
    replace_exact(
        &mut document,
        "uri: https://identity.invalid/.well-known/jwks.json",
        &format!("uri: {issuer_jwks_uri}"),
        1,
    );
    replace_exact(
        &mut document,
        "\n        algorithms:\n          - ES256\n",
        "\n        algorithms: [EdDSA, ES256, RS256]\n",
        1,
    );
    replace_exact(
        &mut document,
        "\nresponseFormats:\n  - signed-jws\n",
        "\nresponseFormats: [signed-jws, sd-jwt-vc]\n",
        1,
    );
    replace_exact(
        &mut document,
        "        responseFormats:\n          - signed-jws\n",
        "        responseFormats: [signed-jws, sd-jwt-vc]\n",
        1,
    );
    replace_exact(
        &mut document,
        &format!("activePublicJwkFile: public-keys/{FIXTURE_SIGNING_KEY_ID}.jwk.json"),
        &format!("activePublicJwkFile: public-keys/{signing_key_id}.jwk.json"),
        1,
    );
    fs::write(&configuration_path, document).expect("the local configuration is written");
    regenerate_discovery_description(bundle_root);
}

/// Turn the copied one-subject acceptance definition into the task-bound form.
/// The tracked source, scripts, requirement, signing and disclosure policy stay
/// byte-for-byte the same; only authentication and selector authority change.
fn rewrite_for_task_grant_profile(bundle_root: &Path, authority_issuer: &str) {
    let configuration_path = bundle_root.join("evidence.yaml");
    let mut document =
        fs::read_to_string(&configuration_path).expect("the staged configuration is readable");
    replace_exact(
        &mut document,
        "\n        allowedClients: unrestricted\n",
        &format!("\n        allowedClients: [{CLIENT_ID}, {TASK_CLIENT_ID}]\n"),
        1,
    );
    replace_exact(
        &mut document,
        "  statutory-caseworker-v1:\n    kind: statutory",
        &format!(
            "  statutory-caseworker-v1:\n    requesterClients: [{TASK_CLIENT_ID}]\n    grantSourceIssuer: {authority_issuer}\n    kind: statutory"
        ),
        1,
    );
    replace_exact(
        &mut document,
        "        subjects:\n          - role: subject\n            lookup: person-demographics-v1\n            valueOrigin: request\n",
        "        subjects:\n          - role: subject\n            lookup: person-demographics-v1\n            valueOrigin: authenticated-grant\n            valueClaims: {given_name: identity.given_name, family_name: identity.family_name, birth_date: identity.birth_date}\n",
        1,
    );
    fs::write(&configuration_path, document).expect("the task-grant configuration is written");
    regenerate_discovery_description(bundle_root);
}

/// Pair the registered exchange client with exactly one assertion authority.
///
/// The authorization server registers the client against every connection it
/// knows and restricts none of them per client, so this is the only place the
/// pairing is stated. It is read at the authentication boundary, before any
/// requirement, and says nothing about a token that carries no assertion
/// authority at all.
fn rewrite_for_assertion_issuer_pairing(bundle_root: &Path, paired_authority: &str) {
    let configuration_path = bundle_root.join("evidence.yaml");
    let mut document =
        fs::read_to_string(&configuration_path).expect("the staged configuration is readable");
    replace_exact(
        &mut document,
        &format!("\n        allowedClients: [{CLIENT_ID}, {TASK_CLIENT_ID}]\n"),
        &format!(
            "\n        allowedClients: [{CLIENT_ID}, {TASK_CLIENT_ID}]\n        assertionIssuers:\n          {TASK_CLIENT_ID}:\n            - \"{paired_authority}\"\n"
        ),
        1,
    );
    fs::write(&configuration_path, document).expect("the paired configuration is written");
    regenerate_discovery_description(bundle_root);
}

fn regenerate_discovery_description(bundle_root: &Path) {
    let config = registry_evidence::config::EvidenceConfig::parse_yaml(
        &fs::read(bundle_root.join("evidence.yaml"))
            .expect("the rewritten configuration is readable"),
    )
    .expect("the rewritten configuration validates");
    let description = registry_evidence::discovery::render(&config)
        .expect("the provider description renders")
        .expect("the acceptance publication remains configured");
    fs::write(bundle_root.join("catalog.jsonld"), description)
        .expect("the provider description is regenerated");
}

fn runtime_document(
    port: u16,
    bundle_root: &Path,
    secret_root: &Path,
    audit_path: &Path,
    source_origin: &str,
) -> String {
    format!(
        r#"apiVersion: id.registrystack.org/formats/evidence/runtime/v1
kind: EvidenceRuntimeConfig
package:
  root: {bundle}
listener:
  bind: 127.0.0.1:{port}
  tlsTermination: operator-controlled-upstream
  trustProxyIdentityHeaders: false
  maximumRequestBytes: 65536
  maximumConcurrentRequests: 64
  requestTimeoutMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
secretProviders:
  file:
    root: {secrets}
signer:
  type: local-jwk
  privateKeyRef: secret:file/signing-key
audit:
  path: {audit}
  retentionDays: 90
outboundTls:
  systemRoots: true
  trustProfiles: {{}}
sourceConnections:
  provider:
    id: provider
    endpoints:
      - endpoint: provider
        baseUrl: {source_origin}
        credential:
          type: static-authorization
          tokenRef: secret:file/source-a-token
    allowedPrivateCidrs: []
"#,
        bundle = bundle_root.display(),
        secrets = secret_root.display(),
        audit = audit_path.display(),
    )
}

/// A fresh Ed25519 private JWK for an externally owned client or token issuer.
fn private_client_jwk(key_id: &str) -> String {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("the test host supplies randomness");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "kid": key_id,
        "d": URL_SAFE_NO_PAD.encode(signing_key.to_bytes()),
        "x": URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
    })
    .to_string()
}

fn generate_key(key_id: &str) -> PrivateJwk {
    PrivateJwk::parse(&private_client_jwk(key_id)).expect("the generated key parses")
}

/// A fresh ES256 private JWK for a client.
fn generate_es256_key(key_id: &str) -> PrivateJwk {
    let signing_key = SigningKey::generate();
    let point = signing_key.verifying_key().to_sec1_point(false);
    let document = json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "kid": key_id,
        "d": URL_SAFE_NO_PAD.encode(signing_key.to_bytes()),
        "x": URL_SAFE_NO_PAD.encode(point.x().expect("the public point has x")),
        "y": URL_SAFE_NO_PAD.encode(point.y().expect("the public point has y")),
    })
    .to_string();
    PrivateJwk::parse(&document).expect("the generated key parses")
}

/// A fresh ES256 service key whose identifier is its RFC 7638 thumbprint.
fn service_key() -> (String, PublicJwk) {
    let signing_key = SigningKey::generate();
    let point = signing_key.verifying_key().to_sec1_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().expect("the public point has x"));
    let y = URL_SAFE_NO_PAD.encode(point.y().expect("the public point has y"));
    let mut public = PublicJwk {
        pub_key: None,
        kty: "EC".to_owned(),
        kid: None,
        alg: Some("ES256".to_owned()),
        crv: Some("P-256".to_owned()),
        x: Some(x.clone()),
        y: Some(y.clone()),
        n: None,
        e: None,
    };
    let key_id = public.jkt().expect("the thumbprint computes");
    public.kid = Some(key_id.clone());
    let private = json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "kid": key_id,
        "d": URL_SAFE_NO_PAD.encode(signing_key.to_bytes()),
        "x": x,
        "y": y,
    })
    .to_string();
    (private, public)
}

fn replace_exact(document: &mut String, from: &str, to: &str, expected: usize) {
    assert_eq!(
        document.matches(from).count(),
        expected,
        "fixture drift for {from}"
    );
    *document = document.replace(from, to);
}

fn write_secret(secret_root: &Path, name: &str, value: &str) {
    let path = secret_root.join(name);
    fs::write(&path, value.as_bytes()).expect("write the synthetic secret");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("the synthetic secret is owner-only");
}

fn copy_tree(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).expect("the tracked fixture is readable") {
        let entry = entry.expect("the fixture entry is readable");
        let destination = target.join(entry.file_name());
        if entry
            .file_type()
            .expect("the fixture file type is readable")
            .is_dir()
        {
            fs::create_dir(&destination).expect("copy the fixture directory");
            copy_tree(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), destination).expect("copy the fixture file");
        }
    }
}

/// Make the staged bundle immutable, as the runtime requires.
/// Republish the staged package after its intended authored changes.
fn refresh_package_envelope(root: &Path) {
    let sum_file = root.join(registry_platform_config::SUM_FILE);
    if sum_file.exists() {
        fs::remove_file(&sum_file).expect("remove the stale package sum file");
    }
    registry_platform_config::write_sum_file(
        root,
        None,
        &registry_evidence::bundle::evidence_package_limits(),
        "evidencectl package",
    )
    .expect("publish the staged test package");
}

fn seal(root: &Path) {
    for entry in fs::read_dir(root).expect("the staged bundle is readable") {
        let entry = entry.expect("the staged entry is readable");
        let child = entry.path();
        if entry
            .file_type()
            .expect("the staged file type is readable")
            .is_dir()
        {
            seal(&child);
            fs::set_permissions(&child, fs::Permissions::from_mode(0o555))
                .expect("the bundle directory is immutable");
        } else {
            fs::set_permissions(&child, fs::Permissions::from_mode(0o444))
                .expect("the bundle file is immutable");
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o555))
        .expect("the bundle root is immutable");
}

/// Restore write permission so the temporary directory can be removed.
fn unseal(root: &Path) {
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let child = entry.path();
        if child.is_dir() {
            unseal(&child);
        } else {
            let _ = fs::set_permissions(&child, fs::Permissions::from_mode(0o644));
        }
    }
}

const PRIVATE_RESIDENCE: &str = "urn:example:fixture:requirement:in-region:v1";

/// Keep the acceptance fixture's signed adapter pack, selectors, validation
/// and access checks. Publish only one mandatory Boolean from its known codes.
fn stage_residence(root: &Path) {
    copy_tree(&fixture_root().with_file_name("residence-region"), root);
    let path = root.join("evidence.yaml");
    let mut definition = fs::read_to_string(&path).unwrap();
    replace_exact(
        &mut definition,
        "kind: information-requirement",
        "kind: criterion",
        1,
    );
    replace_exact(&mut definition, "type: controlled-code", "type: boolean", 1);
    replace_exact(
        &mut definition,
        "constraints:
          codelist: codelists/region-map.yaml
          codelistVersion: 2026-01
          maximumBytes: 32",
        "constraints: {}",
        1,
    );
    fs::write(path, definition.replace("residence-region", "in-region")).unwrap();
    fs::remove_dir_all(root.join("codelists")).unwrap();
    fs::remove_file(root.join("derivations/residence-region.rhai")).unwrap();
    fs::write(
        root.join("derivations/in-region.rhai"),
        include_str!("../../../products/evidence/fixtures/private-operations/residence.rhai"),
    )
    .unwrap();
    let cases = root.join("fixtures/cases.yaml");
    let fixture = fs::read_to_string(&cases)
        .unwrap()
        .replace("residence-region", "in-region")
        .replace("expectedValue: REGION-NORTH", "expectedValue: true")
        .replace("expectedValue: REGION-SOUTH", "expectedValue: false");
    fs::write(cases, fixture).unwrap();
}

async fn start_residence(answer: Value) -> Deployment {
    start_trusting_with_request_burst_jwks_and_task_authority(
        answer,
        None,
        None,
        10,
        None,
        None,
        stage_residence,
    )
    .await
}

/// A closed, independently pinned owner question may release either Boolean,
/// never a first-use assertion, selector, or complete Evidence response.
#[tokio::test]
async fn operation_checks_preserve_negative_findings_and_bound_use() {
    use registry_evidence_client::operations::{Limits, Outcome};
    for (answer, expected) in [
        (
            json!({"total":1,"official_residence_code":"R-101"}),
            Outcome::VerifiedTrue,
        ),
        (
            json!({"total":1,"official_residence_code":"R-201"}),
            Outcome::VerifiedFalse,
        ),
    ] {
        let deployment = start_residence(answer).await;
        let client = deployment.client(&deployment.token());
        let definitions = client.discover().await.unwrap();
        let initial = spec_for(
            &definitions,
            PRIVATE_RESIDENCE,
            "pin-fixture",
            SubjectExpectations::AcceptFirstUse,
        );
        let limits = Limits {
            freshness_seconds: 60,
            maximum_age_seconds: 90,
        };
        assert!(client.check_boolean(&initial, limits).await.is_err());
        let verified = client
            .request_and_verify(&client.prepare(initial).unwrap())
            .await
            .unwrap();
        let pins = verified.pinned_subject_expectations();
        let pinned = spec_for(
            &definitions,
            PRIVATE_RESIDENCE,
            "pin-fixture",
            SubjectExpectations::Pinned(pins.clone()),
        );
        let finding = client.check_boolean(&pinned, limits).await.unwrap();
        assert_eq!(finding.outcome, expected);
        let start = finding.verified_at.unwrap();
        let end = finding.usable_until.unwrap();
        assert!(end > start && end <= start + 60);
        let mismatch = spec_for(
            &definitions,
            PRIVATE_RESIDENCE,
            "other-fixture",
            SubjectExpectations::Pinned(pins),
        );
        assert!(client.check_boolean(&mismatch, limits).await.is_err());
        let mut stale = pinned.clone();
        stale.configuration_revision = format!("sha256:{}", "1".repeat(64));
        assert!(client.check_boolean(&stale, limits).await.is_err());
        drop(deployment);
        tokio::task::yield_now().await;
        let absent = client.check_boolean(&pinned, limits).await.unwrap();
        assert_eq!(absent.outcome, Outcome::Unavailable);
        assert!(absent.verified_at.is_none() && absent.usable_until.is_none());
    }
}

#[tokio::test]
async fn operation_check_does_not_turn_no_match_into_false() {
    use registry_evidence_client::operations::{Limits, Outcome};
    for answer in [
        unresolved_source_answer(),
        json!({"total":2}),
        json!({"total":1,"official_residence_code":"R-000"}),
    ] {
        let deployment = start_residence(answer).await;
        let client = deployment.client(&deployment.token());
        let definitions = client.discover().await.unwrap();
        let pinned = spec_for(
            &definitions,
            PRIVATE_RESIDENCE,
            "no-match",
            SubjectExpectations::Pinned(vec![registry_evidence_client::ExpectedSubjectDocument {
                role: "subject".into(),
                binding: format!("urn:evidence:subject:v1_{}", "A".repeat(43)),
            }]),
        );
        let finding = client
            .check_boolean(
                &pinned,
                Limits {
                    freshness_seconds: 60,
                    maximum_age_seconds: 90,
                },
            )
            .await
            .unwrap();
        assert_eq!(finding.outcome, Outcome::NotEstablished);
        assert!(finding.verified_at.is_none() && finding.usable_until.is_none());
    }
}
