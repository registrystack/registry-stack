// SPDX-License-Identifier: Apache-2.0

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use registry_platform_audit::{
    derive_acting_for_reference, derive_client_pseudonym, derive_principal_pseudonym, AuditProfile,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::{CallContextVerifierConfig, SecretProvider, SecretResolver};
use registry_platform_crypto::{
    generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk, PublicJwk,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{
    access_token_hash, CallContextKeySet, CallContextKeySetError, CallContextVerificationError,
    CallContextVerifier, CallContextVerifierConfigError, CALL_CONTEXT_INVALID_CODE,
    CALL_CONTEXT_TOKEN_TYPE, TXN_TOKEN_HEADER,
};
use crate::call_context::tests::{
    INVALID_DECLARATION_DIGESTS, SYNTHETIC_BARE_DIGEST, SYNTHETIC_DIGEST,
};
use crate::call_context::{
    ActingForContext, CallContextCallerKind, CallContextClaims, CallContextValidationError,
    CallVia, RequesterContext, RunCorrelation, ScheduleContext, TransactionContext, WebhookContext,
    WebhookDelivery, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER,
};
use crate::StaticJwksError;

const TRUST_DOMAIN: &str = "https://service.example";
const PRODUCT_AUDIENCE: &str = "https://breg.example/api";
const OTHER_AUDIENCE: &str = "https://other.example/api";
const DOCUMENTS_AUDIENCE: &str = "https://documents.example/api";
const SIGN_IN_ISSUER: &str = "https://issuer.example";
const SYNTHETIC_TXN: &str = "call-0123456789abcdef";
const SYNTHETIC_PERSON_SUB: &str = "canary-person-subject-01";
const SYNTHETIC_CLIENT_SUB: &str = "canary-machine-client-01";
const SYNTHETIC_INLINE_WEBHOOK_SUB: &str =
    "urn:registry:service:permits-portal:function:intake-hook";
const SYNTHETIC_PARTY: &str = "00000000-0000-4000-8000-000000000001";
const SYNTHETIC_OTHER_PARTY: &str = "00000000-0000-4000-8000-000000000002";
const SYNTHETIC_HEX_PARTY: &str = "00000000-0000-4000-8000-0000000000ab";
const SYNTHETIC_OCCURRENCE: &str = "2026-12-14T09:00:00Z";
const SYNTHETIC_BEARER: &str = "canary.synthetic.bearer-token-value";
const NOW: i64 = 1_765_700_030;
const IAT: i64 = 1_765_700_000;
const EXP: i64 = 1_765_700_060;

pub(in crate::call_context) fn generate_es256_key(kid: &str) -> PrivateJwk {
    let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("generate ES256 key");
    key.kid = Some(kid.to_owned());
    key
}

fn jwks_bytes(keys: &[PublicJwk]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": keys })).expect("serialize JWKS")
}

fn jwks_json_bytes(keys: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": keys })).expect("serialize JWKS JSON")
}

fn sign_raw_jws(header: &Value, payload: &Value, key: &PrivateJwk) -> String {
    let header_bytes = serde_json::to_vec(header).expect("serialize header");
    let payload_bytes = serde_json::to_vec(payload).expect("serialize payload");
    sign_raw_bytes(&header_bytes, &payload_bytes, key)
}

pub(in crate::call_context) fn sign_raw_bytes(
    header_bytes: &[u8],
    payload_bytes: &[u8],
    key: &PrivateJwk,
) -> String {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_bytes),
        URL_SAFE_NO_PAD.encode(payload_bytes)
    );
    let signature = sign(signing_input.as_bytes(), key).expect("sign compact JWS");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

pub(in crate::call_context) fn sign_claims(claims: &CallContextClaims, key: &PrivateJwk) -> String {
    let kid = key.kid.as_deref().expect("key has kid");
    let header = json!({
        "alg": "ES256",
        "typ": CALL_CONTEXT_TOKEN_TYPE,
        "kid": kid,
    });
    let payload = serde_json::to_value(claims).expect("serialize claims");
    sign_raw_jws(&header, &payload, key)
}

fn expected_ath(bearer: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bearer.as_bytes()))
}

fn headers_with_txn(token: &str) -> HeaderMap {
    headers_from_raw(TXN_TOKEN_HEADER, &[token.as_bytes()])
}

fn headers_from_raw(name: &'static str, values: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append(
            HeaderName::from_static(name),
            HeaderValue::from_bytes(value).expect("valid header value"),
        );
    }
    headers
}

fn base_claims(sub: &str, caller_kind: CallContextCallerKind, via: CallVia) -> CallContextClaims {
    CallContextClaims {
        txn: SYNTHETIC_TXN.to_owned(),
        jti: None,
        sub: sub.to_owned(),
        aud: TRUST_DOMAIN.to_owned(),
        iat: IAT,
        exp: EXP,
        nbf: None,
        ath: expected_ath(SYNTHETIC_BEARER),
        scope: None,
        req_wl: None,
        tctx: TransactionContext {
            audience: PRODUCT_AUDIENCE.to_owned(),
            declaration_digest: None,
            service_role: None,
            run: None,
            schedule: None,
            webhook: None,
            acting_for: None,
        },
        rctx: RequesterContext {
            caller_kind,
            via,
            sign_in: None,
            sign_in_issuer: None,
            sign_in_external: None,
            product_issuer: None,
            person_roles: None,
            caller_role: None,
        },
    }
}

fn with_function(mut claims: CallContextClaims, function_id: &str) -> CallContextClaims {
    claims.scope = Some(function_id.to_owned());
    claims.req_wl = Some("permits-portal".to_owned());
    claims.tctx.declaration_digest = Some(SYNTHETIC_DIGEST.to_owned());
    claims
}

fn direct_page_party_claims() -> CallContextClaims {
    let mut claims = base_claims(
        SYNTHETIC_PERSON_SUB,
        CallContextCallerKind::Person,
        CallVia::Page,
    );
    claims.tctx.acting_for = Some(ActingForContext {
        register: PRODUCT_AUDIENCE.to_owned(),
        party: SYNTHETIC_PARTY.to_owned(),
    });
    claims.rctx.sign_in = Some("citizen".to_owned());
    claims.rctx.sign_in_issuer = Some(SIGN_IN_ISSUER.to_owned());
    claims
}

fn person_function_claims(
    function_id: &str,
    service_role: Option<&str>,
    acting_for: Option<ActingForContext>,
) -> CallContextClaims {
    let mut claims = with_function(
        base_claims(
            SYNTHETIC_PERSON_SUB,
            CallContextCallerKind::Person,
            CallVia::Page,
        ),
        function_id,
    );
    claims.rctx.sign_in = Some("citizen".to_owned());
    claims.rctx.sign_in_issuer = Some(SIGN_IN_ISSUER.to_owned());
    claims.tctx.service_role = service_role.map(ToOwned::to_owned);
    claims.tctx.acting_for = acting_for;
    claims
}

fn machine_claims() -> CallContextClaims {
    let mut claims = with_function(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Machine,
        ),
        "sync-records",
    );
    claims.rctx.caller_role = Some("batch-sync".to_owned());
    claims.tctx.service_role = Some("registry-writer".to_owned());
    claims
}

fn scheduled_round_claims() -> CallContextClaims {
    let mut claims = with_function(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Schedule,
        ),
        "nightly-sweep",
    );
    claims.tctx.run = Some(RunCorrelation {
        id: "run-schedule-01".to_owned(),
        step: "sweep".to_owned(),
        attempt: 1,
    });
    claims.tctx.schedule = Some(ScheduleContext {
        occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
    });
    claims
}

fn queued_webhook_claims() -> CallContextClaims {
    let mut claims = with_function(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Webhook,
        ),
        "process-event",
    );
    claims.tctx.run = Some(RunCorrelation {
        id: "run-webhook-01".to_owned(),
        step: "dispatch".to_owned(),
        attempt: 1,
    });
    claims.tctx.webhook = Some(WebhookContext {
        event_id: "evt-synthetic-01".to_owned(),
        delivery: WebhookDelivery::Queued,
    });
    claims
}

fn inline_webhook_claims() -> CallContextClaims {
    let mut claims = with_function(
        base_claims(
            SYNTHETIC_INLINE_WEBHOOK_SUB,
            CallContextCallerKind::Service,
            CallVia::Webhook,
        ),
        "intake-hook",
    );
    claims.tctx.webhook = Some(WebhookContext {
        event_id: "evt-synthetic-02".to_owned(),
        delivery: WebhookDelivery::Inline,
    });
    claims.tctx.service_role = Some("intake-writer".to_owned());
    claims
}

pub(in crate::call_context) fn build_verifier(keys: &[&PrivateJwk]) -> CallContextVerifier {
    let publics: Vec<PublicJwk> = keys.iter().map(|key| key.public()).collect();
    CallContextVerifier::from_jwks_bytes(TRUST_DOMAIN, &jwks_bytes(&publics))
        .expect("build verifier from ES256 JWKS")
}

#[derive(Clone, Copy)]
struct ExpectedRefusal {
    error: CallContextVerificationError,
    reason: &'static str,
    failed_check: FailedCheck,
}

impl ExpectedRefusal {
    const fn new(
        error: CallContextVerificationError,
        reason: &'static str,
        failed_check: FailedCheck,
    ) -> Self {
        Self {
            error,
            reason,
            failed_check,
        }
    }
}

fn assert_expected_refusal(
    case: &str,
    err: CallContextVerificationError,
    expected: ExpectedRefusal,
    extra_forbidden: &[&str],
) {
    assert_eq!(err, expected.error, "case `{case}` returned wrong error");
    assert_eq!(err.code(), CALL_CONTEXT_INVALID_CODE, "case `{case}` code");
    assert_eq!(err.http_status(), 400, "case `{case}` status");
    assert_eq!(err.reason(), expected.reason, "case `{case}` reason");
    assert_eq!(
        err.failed_check(),
        expected.failed_check,
        "case `{case}` failed_check"
    );

    let formatted = format!("{err} {err:?} {}", err.reason());
    assert!(
        !formatted.contains("canary")
            && !formatted.contains(SYNTHETIC_PARTY)
            && !formatted.contains(SYNTHETIC_TXN)
            && extra_forbidden
                .iter()
                .all(|value| value.is_empty() || !formatted.contains(value)),
        "case `{case}` leaked sensitive or token value into diagnostics"
    );
}

fn check_refused(
    verifier: &CallContextVerifier,
    case: &str,
    headers: &HeaderMap,
    bearer: &str,
    expected: ExpectedRefusal,
) {
    let Err(err) = verifier.verify_optional_header_at(headers, PRODUCT_AUDIENCE, bearer, NOW)
    else {
        panic!("case `{case}` must be refused");
    };
    assert_expected_refusal(case, err, expected, &[]);
}

fn header_with(field: &str, value: Value) -> Value {
    let mut header = json!({"alg": "ES256", "typ": CALL_CONTEXT_TOKEN_TYPE, "kid": "ctx-k1"});
    header[field] = value;
    header
}

fn header_without(field: &str) -> Value {
    let mut header = json!({"alg": "ES256", "typ": CALL_CONTEXT_TOKEN_TYPE, "kid": "ctx-k1"});
    header.as_object_mut().expect("header object").remove(field);
    header
}

#[test]
fn access_token_hash_computes_unpadded_base64url_sha256() {
    let hash = access_token_hash(SYNTHETIC_BEARER);
    assert_eq!(hash, expected_ath(SYNTHETIC_BEARER));
    assert_eq!(hash.len(), 43);
    assert!(!hash.contains('='));
}

#[test]
fn absent_txn_token_header_returns_none_and_leaves_acting_for_header_to_policy() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    let empty = HeaderMap::new();
    assert_eq!(
        verifier.verify_optional_header_at(&empty, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW),
        Ok(None)
    );

    let mut with_acting_for = HeaderMap::new();
    with_acting_for.insert(
        HeaderName::from_static(ACTING_FOR_HEADER),
        HeaderValue::from_static(SYNTHETIC_PARTY),
    );
    assert_eq!(
        verifier.verify_optional_header_at(
            &with_acting_for,
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW
        ),
        Ok(None)
    );
}

#[test]
fn a_verified_context_converts_to_the_exact_audit_shape_for_each_of_the_valid_cases() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let hasher = AuditProfile::production_from_secret_bytes(vec![42; 32].into())
        .expect("synthetic audit profile")
        .key_hasher();
    let principal = derive_principal_pseudonym(&hasher, SIGN_IN_ISSUER, SYNTHETIC_PERSON_SUB)
        .expect("principal pseudonym");
    let party = derive_acting_for_reference(&hasher, PRODUCT_AUDIENCE, SYNTHETIC_PARTY)
        .expect("party reference");
    let client = derive_client_pseudonym(&hasher, SYNTHETIC_CLIENT_SUB).expect("client pseudonym");
    let inline = derive_client_pseudonym(&hasher, SYNTHETIC_INLINE_WEBHOOK_SUB)
        .expect("inline webhook pseudonym");
    let mut person_function = documents_party_claims(PRODUCT_AUDIENCE);
    person_function.tctx.service_role = Some("document-reader".to_owned());

    for (case, claims, mut expected) in [
        (
            "direct page",
            direct_page_party_claims(),
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "person", "via": "page",
                "signIn": "citizen", "principalPseudonym": principal,
                "actingForRegister": PRODUCT_AUDIENCE, "actingForReference": party,
            }),
        ),
        (
            "person function",
            person_function,
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "person", "via": "page",
                "signIn": "citizen", "principalPseudonym": principal,
                "actingForRegister": PRODUCT_AUDIENCE, "actingForReference": party,
                "function": "download-document", "declarationDigest": SYNTHETIC_DIGEST,
                "serviceRole": "document-reader",
            }),
        ),
        (
            "machine",
            machine_claims(),
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "service", "via": "machine",
                "function": "sync-records", "declarationDigest": SYNTHETIC_DIGEST,
                "clientPseudonym": client, "callerRole": "batch-sync", "serviceRole": "registry-writer",
            }),
        ),
        (
            "schedule",
            scheduled_round_claims(),
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "service", "via": "schedule",
                "function": "nightly-sweep", "declarationDigest": SYNTHETIC_DIGEST,
                "clientPseudonym": client,
                "runId": "run-schedule-01", "runStep": "sweep", "runAttempt": 1,
            }),
        ),
        (
            "queued webhook",
            queued_webhook_claims(),
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "service", "via": "webhook",
                "function": "process-event", "declarationDigest": SYNTHETIC_DIGEST,
                "clientPseudonym": client, "webhookEventId": "evt-synthetic-01",
                "runId": "run-webhook-01", "runStep": "dispatch", "runAttempt": 1,
            }),
        ),
        (
            "inline webhook",
            inline_webhook_claims(),
            json!({
                "callId": SYNTHETIC_TXN, "callerKind": "service", "via": "webhook",
                "function": "intake-hook", "declarationDigest": SYNTHETIC_DIGEST,
                "clientPseudonym": inline, "webhookEventId": "evt-synthetic-02",
                "serviceRole": "intake-writer",
            }),
        ),
    ] {
        let context = verify_claims(&verifier, &key, &claims);
        let keyed = context.to_audit(Some(&hasher)).expect("keyed audit");
        assert_eq!(json!(keyed), expected, "{case} with a key");

        let fields = expected.as_object_mut().expect("audit object");
        fields.remove("principalPseudonym");
        fields.remove("clientPseudonym");
        fields.remove("actingForRegister");
        fields.remove("actingForReference");
        let keyless = context.to_audit(None).expect("keyless audit");
        assert_eq!(json!(keyless), expected, "{case} without a key");
    }
}

fn direct_page_claims() -> CallContextClaims {
    let mut claims = direct_page_party_claims();
    claims.tctx.audience = DOCUMENTS_AUDIENCE.to_owned();
    claims.tctx.acting_for = None;
    claims
}

fn direct_page_audit_hasher() -> registry_platform_audit::AuditKeyHasher {
    let secret = registry_platform_crypto::random_base64url(32).expect("fixture audit key");
    AuditProfile::production_from_secret_bytes(secret.into_bytes().into())
        .expect("audit profile")
        .key_hasher()
}

#[test]
fn direct_page_audit_follows_the_verifiers_party_requirement() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let mut required = verifier
        .verify_token_at(
            &sign_claims(&direct_page_party_claims(), &key),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("direct page with a party");
    let optional = verifier
        .accept_direct_page_without_party()
        .verify_token_at(
            &sign_claims(&direct_page_claims(), &key),
            DOCUMENTS_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("direct page without a party");
    let hasher = direct_page_audit_hasher();
    for audit_key in [Some(&hasher), None] {
        required.to_audit(audit_key).expect("chosen party");
        optional.to_audit(audit_key).expect("no party required");
    }
    required.acting_for = None;
    for audit_key in [Some(&hasher), None] {
        assert_eq!(
            required.to_audit(audit_key).unwrap_err(),
            super::CallContextAuditError::InvalidField("actingFor")
        );
    }
}

#[test]
fn a_direct_page_call_without_a_party_verifies_as_a_person() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]).accept_direct_page_without_party();
    let context = verifier
        .verify_token_at(
            &sign_claims(&direct_page_claims(), &key),
            DOCUMENTS_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("the verifier asked for this shape");
    let person = context.person().expect("a person");
    assert_eq!(person.sign_in_issuer, SIGN_IN_ISSUER);
    assert_eq!(person.subject, SYNTHETIC_PERSON_SUB);
    assert!(context.acting_for.is_none());
    assert!(context.service_role.is_none());
    assert!(context.function.is_none());

    let hasher = direct_page_audit_hasher();
    let audit = context.to_audit(Some(&hasher)).expect("keyed audit");
    assert_eq!(
        json!(audit),
        json!({
            "callId": SYNTHETIC_TXN, "callerKind": "person", "via": "page",
            "signIn": "citizen",
            "principalPseudonym": derive_principal_pseudonym(
                &hasher, SIGN_IN_ISSUER, SYNTHETIC_PERSON_SUB
            ).unwrap(),
        })
    );
}

#[test]
fn a_direct_page_call_without_a_party_is_refused_by_every_verifier_that_did_not_ask() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let missing_party = CallContextVerificationError::InvalidClaims(
        CallContextValidationError::MissingRequiredClaim("tctx.actingFor"),
    );
    let token = sign_claims(&direct_page_claims(), &key);
    assert_eq!(
        verifier.verify_token_at(&token, DOCUMENTS_AUDIENCE, SYNTHETIC_BEARER, NOW),
        Err(missing_party)
    );
    assert_eq!(
        verifier
            .verify_forwarded_token_at(&token, NOW)
            .map(|_| ())
            .unwrap_err(),
        missing_party
    );
}

#[test]
fn accepting_a_direct_page_call_without_a_party_relaxes_no_other_rule() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]).accept_direct_page_without_party();
    let verify = |mutate: ClaimsMutator| {
        let mut claims = direct_page_claims();
        mutate(&mut claims);
        verifier
            .verify_token_at(
                &sign_claims(&claims, &key),
                DOCUMENTS_AUDIENCE,
                SYNTHETIC_BEARER,
                NOW,
            )
            .map(|_| ())
    };
    let invalid = CallContextVerificationError::InvalidClaims;
    assert_eq!(verify(|_| ()), Ok(()));
    let cases: [(ClaimsMutator, CallContextVerificationError); 5] = [
        (
            |claims| claims.tctx.service_role = Some("document-reader".to_owned()),
            invalid(CallContextValidationError::DisallowedClaim(
                "tctx.serviceRole",
            )),
        ),
        (
            |claims| claims.rctx.sign_in_issuer = None,
            invalid(CallContextValidationError::MissingRequiredClaim(
                "rctx.signInIssuer",
            )),
        ),
        (
            |claims| {
                claims.tctx.acting_for = Some(ActingForContext {
                    register: PRODUCT_AUDIENCE.to_owned(),
                    party: "not-a-uuid".to_owned(),
                });
            },
            invalid(CallContextValidationError::InvalidClaimValue(
                "tctx.actingFor.party",
            )),
        ),
        (
            |claims| claims.tctx.audience = PRODUCT_AUDIENCE.to_owned(),
            CallContextVerificationError::TargetAudienceMismatch,
        ),
        (
            |claims| claims.ath = expected_ath("another.bearer"),
            CallContextVerificationError::AccessTokenHashMismatch,
        ),
    ];
    for (mutate, expected) in cases {
        assert_eq!(verify(mutate), Err(expected));
    }
    // A machine call never becomes a direct page call.
    let mut machine = machine_claims();
    machine.scope = None;
    machine.req_wl = None;
    machine.tctx.declaration_digest = None;
    machine.tctx.audience = DOCUMENTS_AUDIENCE.to_owned();
    assert_eq!(
        verifier
            .verify_token_at(
                &sign_claims(&machine, &key),
                DOCUMENTS_AUDIENCE,
                SYNTHETIC_BEARER,
                NOW,
            )
            .map(|_| ()),
        Err(invalid(CallContextValidationError::MissingFunctionClaims))
    );
}

#[test]
fn verifies_every_valid_call_shape_into_typed_context() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    // 1. Direct page call with chosen party.
    let direct_token = sign_claims(&direct_page_party_claims(), &key);
    let direct = verifier
        .verify_optional_header_at(
            &headers_with_txn(&direct_token),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("direct page with party verifies")
        .expect("context present");
    assert_eq!(direct.call_id, SYNTHETIC_TXN);
    assert_eq!(direct.trust_domain, TRUST_DOMAIN);
    assert_eq!(direct.audience, PRODUCT_AUDIENCE);
    assert_eq!(direct.issued_at, IAT);
    assert_eq!(direct.expires_at, EXP);
    assert_eq!(direct.caller_kind(), CallContextCallerKind::Person);
    assert_eq!(direct.via(), CallVia::Page);
    assert!(direct.function.is_none());
    assert!(direct.service_role.is_none());
    assert_eq!(
        direct.acting_for,
        Some(ActingForContext {
            register: PRODUCT_AUDIENCE.to_owned(),
            party: SYNTHETIC_PARTY.to_owned(),
        })
    );
    let person = direct.person().expect("person subject");
    assert_eq!(person.sign_in_issuer, SIGN_IN_ISSUER);
    assert_eq!(person.subject, SYNTHETIC_PERSON_SUB);
    assert_eq!(person.sign_in, "citizen");
    assert!(direct.service().is_none());

    // 2. Person function call (asCaller without party).
    let person_fn_token = sign_claims(&person_function_claims("submit-form", None, None), &key);
    let person_fn = verifier
        .verify_token_at(&person_fn_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("person function asCaller verifies");
    assert_eq!(person_fn.caller_kind(), CallContextCallerKind::Person);
    assert_eq!(person_fn.via(), CallVia::Page);
    assert!(person_fn.acting_for.is_none());
    assert!(person_fn.service_role.is_none());
    let fn_meta = person_fn.function.as_ref().expect("function metadata");
    assert_eq!(fn_meta.function, "submit-form");
    assert_eq!(fn_meta.service, "permits-portal");
    assert_eq!(fn_meta.declaration_digest, SYNTHETIC_DIGEST);

    // 3. Person function call asService toward another audience carrying a BReg register.
    // Proves register matching is NOT forced to equal accepted_audience here.
    let mut other_service_claims = person_function_claims(
        "start-application",
        Some("workflow-starter"),
        Some(ActingForContext {
            register: PRODUCT_AUDIENCE.to_owned(),
            party: SYNTHETIC_PARTY.to_owned(),
        }),
    );
    other_service_claims.tctx.audience = OTHER_AUDIENCE.to_owned();
    let other_service_token = sign_claims(&other_service_claims, &key);
    let mut other_headers = headers_with_txn(&other_service_token);
    other_headers.insert(
        HeaderName::from_static(ACTING_FOR_HEADER),
        HeaderValue::from_static("different-party-left-to-policy-layer"),
    );
    let other_service = verifier
        .verify_optional_header_at(&other_headers, OTHER_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("person asService to another audience verifies without header/register policy")
        .expect("context present");
    assert_eq!(other_service.audience, OTHER_AUDIENCE);
    assert_eq!(
        other_service.service_role.as_deref(),
        Some("workflow-starter")
    );
    assert_eq!(
        other_service.acting_for,
        Some(ActingForContext {
            register: PRODUCT_AUDIENCE.to_owned(),
            party: SYNTHETIC_PARTY.to_owned(),
        })
    );

    // 4. Machine call with both independent callerRole and serviceRole.
    let machine_token = sign_claims(&machine_claims(), &key);
    let machine = verifier
        .verify_token_at(&machine_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("machine call verifies");
    assert_eq!(machine.caller_kind(), CallContextCallerKind::Service);
    assert_eq!(machine.via(), CallVia::Machine);
    assert_eq!(
        machine
            .function
            .as_ref()
            .expect("function metadata")
            .declaration_digest,
        SYNTHETIC_DIGEST
    );
    assert_eq!(machine.service_role.as_deref(), Some("registry-writer"));
    let machine_sub = machine.service().expect("service subject");
    assert_eq!(machine_sub.client, SYNTHETIC_CLIENT_SUB);
    assert_eq!(machine_sub.via, CallVia::Machine);
    assert_eq!(machine_sub.caller_role.as_deref(), Some("batch-sync"));
    assert!(machine_sub.run.is_none());
    assert!(machine_sub.schedule.is_none());
    assert!(machine_sub.webhook.is_none());

    // 5. Scheduled round.
    let sched_token = sign_claims(&scheduled_round_claims(), &key);
    let sched = verifier
        .verify_token_at(&sched_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("scheduled round verifies");
    let sched_sub = sched.service().expect("service subject");
    assert_eq!(sched_sub.via, CallVia::Schedule);
    assert_eq!(
        sched_sub.schedule,
        Some(ScheduleContext {
            occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
        })
    );
    assert!(sched_sub.run.is_some());

    // 6. Queued webhook.
    let queued_token = sign_claims(&queued_webhook_claims(), &key);
    let queued = verifier
        .verify_token_at(&queued_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("queued webhook verifies");
    let queued_sub = queued.service().expect("service subject");
    assert_eq!(queued_sub.via, CallVia::Webhook);
    assert_eq!(
        queued_sub.webhook,
        Some(WebhookContext {
            event_id: "evt-synthetic-01".to_owned(),
            delivery: WebhookDelivery::Queued,
        })
    );
    assert!(queued_sub.run.is_some());

    // 7. Inline webhook.
    let inline_token = sign_claims(&inline_webhook_claims(), &key);
    let inline = verifier
        .verify_token_at(&inline_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("inline webhook verifies");
    let inline_sub = inline.service().expect("service subject");
    assert_eq!(inline_sub.client, SYNTHETIC_INLINE_WEBHOOK_SUB);
    assert_eq!(inline_sub.via, CallVia::Webhook);
    assert_eq!(
        inline_sub.webhook,
        Some(WebhookContext {
            event_id: "evt-synthetic-02".to_owned(),
            delivery: WebhookDelivery::Inline,
        })
    );
    assert!(inline_sub.run.is_none());
    assert!(inline_sub.caller_role.is_none());
    assert_eq!(inline.service_role.as_deref(), Some("intake-writer"));
}

#[test]
fn fixed_clock_leeway_accepts_within_30s_window_and_refuses_beyond() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    for (case, iat, exp, nbf) in [
        ("expired_within_leeway_accepted", NOW - 89, NOW - 29, None),
        (
            "expired_at_leeway_boundary_accepted",
            NOW - 90,
            NOW - 30,
            None,
        ),
        (
            "iat_in_future_within_leeway_accepted",
            NOW + 29,
            NOW + 89,
            None,
        ),
        ("iat_at_leeway_boundary_accepted", NOW + 30, NOW + 90, None),
        ("nbf_within_leeway_accepted", NOW, NOW + 60, Some(NOW + 30)),
        ("lifetime_60_exact_accepted", NOW, NOW + 60, None),
        ("lifetime_1_exact_accepted", NOW, NOW + 1, None),
    ] {
        let mut claims = direct_page_party_claims();
        claims.iat = iat;
        claims.exp = exp;
        claims.nbf = nbf;
        let token = sign_claims(&claims, &key);
        verifier
            .verify_token_at(&token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
            .unwrap_or_else(|err| panic!("case `{case}` must verify, got {err:?}"));
    }
}

#[test]
fn does_not_require_sub_equality_with_bearer_token() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    // Bearer is a synthetic JWT carrying a service subject that differs from
    // the person subject in Txn-Token (asService call / external sign-in).
    let service_bearer = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"at+jwt","kid":"idp-k1"}"#),
        URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://idp.example","sub":"service-account-different-sub","aud":"https://breg.example/api","exp":1765700999}"#
        ),
        URL_SAFE_NO_PAD.encode(b"synthetic-bearer-signature")
    );
    let mut claims = person_function_claims("submit-form", Some("lookup"), None);
    claims.sub = "person-at-external-idp".to_owned();
    claims.ath = expected_ath(&service_bearer);
    let token = sign_claims(&claims, &key);

    let verified = verifier
        .verify_token_at(&token, PRODUCT_AUDIENCE, &service_bearer, NOW)
        .expect("verifier checks ath and audience, never sub equality");
    assert_eq!(
        verified.person().expect("person").subject,
        "person-at-external-idp"
    );
}

#[test]
fn an_external_sign_in_reaches_the_verified_person_as_signed() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    for said in [None, Some(false), Some(true)] {
        let mut claims = person_function_claims("submit-form", Some("lookup"), None);
        claims.rctx.sign_in_external = said;
        let token = sign_claims(&claims, &key);
        let wire = serde_json::to_value(&claims).unwrap();
        assert_eq!(
            wire["rctx"].get("signInExternal"),
            said.map(Value::Bool).as_ref()
        );
        let verified = verifier
            .verify_token_at(&token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
            .unwrap();
        assert_eq!(verified.person().unwrap().sign_in_external, said);
    }
}

#[test]
fn a_product_issuer_stands_beside_the_sign_in_issuer_and_is_never_blank() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let verify = |issuer: Option<&str>| {
        let mut claims = person_function_claims("submit-form", Some("lookup"), None);
        claims.rctx.product_issuer = issuer.map(str::to_owned);
        let wire = serde_json::to_value(&claims).unwrap();
        assert_eq!(
            wire["rctx"].get("productIssuer"),
            issuer.map(Value::from).as_ref()
        );
        verifier.verify_token_at(
            &sign_claims(&claims, &key),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
    };
    let unsaid = verify(None).unwrap();
    assert_eq!(unsaid.person().unwrap().product_issuer, None);
    let verified = verify(Some("https://products.example")).unwrap();
    let person = verified.person().unwrap();
    assert_eq!(
        person.product_issuer.as_deref(),
        Some("https://products.example")
    );
    assert_eq!(
        person.sign_in_issuer,
        unsaid.person().unwrap().sign_in_issuer
    );
    assert!(!format!("{person:?}").contains("https://products.example"));
    assert!(matches!(
        verify(Some(" ")),
        Err(CallContextVerificationError::InvalidClaims(_))
    ));
}

#[test]
fn a_context_identifier_is_optional_and_never_blank() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let verify = |jti: Option<&str>| {
        let mut claims = person_function_claims("submit-form", Some("lookup"), None);
        claims.jti = jti.map(str::to_owned);
        verifier.verify_token_at(
            &sign_claims(&claims, &key),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
    };
    assert_eq!(verify(None).unwrap().context_id, None);
    let first = verify(Some("context-1")).unwrap();
    let second = verify(Some("context-2")).unwrap();
    assert_eq!(first.call_id, second.call_id);
    assert_eq!(first.context_id.as_deref(), Some("context-1"));
    assert_eq!(second.context_id.as_deref(), Some("context-2"));
    assert!(matches!(
        verify(Some(" ")),
        Err(CallContextVerificationError::InvalidClaims(_))
    ));
}

#[test]
fn a_service_context_cannot_describe_a_sign_in() {
    let key = generate_es256_key("ctx-k1");
    let mut external = machine_claims();
    external.rctx.sign_in_external = Some(false);
    let mut named = machine_claims();
    named.rctx.product_issuer = Some("https://products.example".to_owned());
    for (claims, claim) in [
        (external, "rctx.signInExternal"),
        (named, "rctx.productIssuer"),
    ] {
        assert_eq!(
            build_verifier(&[&key]).verify_token_at(
                &sign_claims(&claims, &key),
                PRODUCT_AUDIENCE,
                SYNTHETIC_BEARER,
                NOW
            ),
            Err(CallContextVerificationError::InvalidClaims(
                CallContextValidationError::DisallowedClaim(claim)
            ))
        );
    }
}

#[test]
fn ignores_unknown_claims_including_iss_at_every_level() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    let header = json!({
        "alg": "ES256",
        "typ": CALL_CONTEXT_TOKEN_TYPE,
        "kid": "ctx-k1",
        "futureHeader": "ignored"
    });
    let payload = json!({
        "iss": "https://unexpected.example",
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": TRUST_DOMAIN,
        "iat": IAT,
        "exp": EXP,
        "ath": expected_ath(SYNTHETIC_BEARER),
        "futureTopLevel": { "nested": [1, 2, 3] },
        "tctx": {
            "audience": PRODUCT_AUDIENCE,
            "actingFor": {
                "register": PRODUCT_AUDIENCE,
                "party": SYNTHETIC_PARTY,
                "futureActingFor": true
            },
            "futureTctx": "ignored"
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SIGN_IN_ISSUER,
            "futureRctx": 42
        }
    });
    let token = sign_raw_jws(&header, &payload, &key);
    let verified = verifier
        .verify_token_at(&token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("unknown claims including iss must be ignored");
    assert_eq!(verified.call_id, SYNTHETIC_TXN);
}

fn verifier_config() -> CallContextVerifierConfig {
    serde_json::from_value(json!({
        "trustDomain": TRUST_DOMAIN,
        "jwksSource": {"type": "static", "documentRef": "secret:file/canary-context-jwks"}
    }))
    .expect("static call context configuration")
}

fn write_public_document(path: &std::path::Path, document: &[u8]) {
    std::fs::write(path, document).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn supports_published_key_rotation_and_rejects_retired_or_cross_signed_keys() {
    let config = verifier_config();
    let root = tempfile::tempdir().unwrap();
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
    let path = root.path().join(config.document_ref().name());
    let old_key = generate_es256_key("ctx-rot-1");
    let new_key = generate_es256_key("ctx-rot-2");

    let old_token = sign_claims(&direct_page_party_claims(), &old_key);
    let new_token = sign_claims(&scheduled_round_claims(), &new_key);

    // Overlap phase: both public keys published in pinned JWKS.
    write_public_document(&path, &jwks_bytes(&[old_key.public(), new_key.public()]));
    let overlap_verifier = CallContextVerifier::from_config(&config, &secrets).unwrap();
    assert_eq!(overlap_verifier.trust_domain(), TRUST_DOMAIN);
    assert_eq!(overlap_verifier.key_set().len(), 2);
    assert_eq!(
        overlap_verifier.key_set().key_ids().collect::<Vec<_>>(),
        vec!["ctx-rot-1", "ctx-rot-2"]
    );
    overlap_verifier
        .verify_token_at(&old_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("old key verifies during rotation overlap");
    overlap_verifier
        .verify_token_at(&new_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("new key verifies during rotation overlap");

    // Cross-signing: header names old kid, signature comes from new key.
    let claims_value = serde_json::to_value(direct_page_party_claims()).expect("value");
    let cross_header = json!({
        "alg": "ES256",
        "typ": CALL_CONTEXT_TOKEN_TYPE,
        "kid": "ctx-rot-1",
    });
    let cross_signed = sign_raw_jws(&cross_header, &claims_value, &new_key);
    assert_eq!(
        overlap_verifier.verify_token_at(&cross_signed, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW),
        Err(CallContextVerificationError::SignatureInvalid)
    );

    // Post-rotation phase: old public key removed from pinned JWKS.
    write_public_document(&path, &jwks_bytes(&[new_key.public()]));
    overlap_verifier
        .verify_token_at(&old_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("the running verifier keeps its pinned keys until rebuilt");
    let rotated_verifier = CallContextVerifier::from_config(&config, &secrets).unwrap();
    assert_eq!(
        rotated_verifier.verify_token_at(&old_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW),
        Err(CallContextVerificationError::UnknownKeyId)
    );
    rotated_verifier
        .verify_token_at(&new_token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("new key still verifies after old key is removed");
}

#[test]
fn from_config_refuses_unavailable_or_malformed_documents_without_exposing_values() {
    let config = verifier_config();
    let root = tempfile::tempdir().unwrap();
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
    let path = root.path().join(config.document_ref().name());
    let check_error = |expected| {
        let err = CallContextVerifier::from_config(&config, &secrets).unwrap_err();
        assert_eq!(err, expected);
        let diagnostic = format!("{err} {err:?}");
        assert!(!diagnostic.contains("canary"));
        assert!(!diagnostic.contains(TRUST_DOMAIN));
        assert!(!diagnostic.contains(root.path().to_string_lossy().as_ref()));
    };

    check_error(CallContextVerifierConfigError::DocumentUnavailable);
    write_public_document(&path, b"canary-malformed-document");
    check_error(CallContextVerifierConfigError::KeySet(
        CallContextKeySetError::StaticJwks(StaticJwksError::NotJson),
    ));
    #[cfg(unix)]
    {
        // The resolver must refuse a group-writable file before parsing it.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        check_error(CallContextVerifierConfigError::DocumentUnavailable);
    }
}

fn check_token_refusals(
    verifier: &CallContextVerifier,
    expected: ExpectedRefusal,
    cases: &[(&str, String)],
) {
    for (case, token) in cases {
        check_refused(
            verifier,
            case,
            &headers_with_txn(token),
            SYNTHETIC_BEARER,
            expected,
        );
    }
}

fn check_header_refusals(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    payload: &Value,
    expected: ExpectedRefusal,
    cases: &[(&str, Value)],
) {
    for (case, header) in cases {
        let token = sign_raw_jws(header, payload, key);
        check_refused(
            verifier,
            case,
            &headers_with_txn(&token),
            SYNTHETIC_BEARER,
            expected,
        );
    }
}

type ClaimsFactory = fn() -> CallContextClaims;
type ClaimsMutator = fn(&mut CallContextClaims);
type RawHeaderCase<'a> = (&'a str, &'a [&'a [u8]]);

fn check_claim_refusals(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    expected: ExpectedRefusal,
    cases: &[(&str, ClaimsFactory, ClaimsMutator)],
) {
    for &(case, base, mutate) in cases {
        let mut claims = base();
        mutate(&mut claims);
        let token = sign_claims(&claims, key);
        check_refused(
            verifier,
            case,
            &headers_with_txn(&token),
            SYNTHETIC_BEARER,
            expected,
        );
    }
}

fn assert_header_framing_refusals(verifier: &CallContextVerifier, valid_token: &str) {
    use CallContextVerificationError as Ver;

    let padded_token = format!(" {valid_token} ");
    let dup_header = ExpectedRefusal::new(
        Ver::DuplicateHeader,
        "duplicate-header",
        FailedCheck::CredentialMalformed,
    );
    let malformed = ExpectedRefusal::new(
        Ver::MalformedToken,
        "malformed-token",
        FailedCheck::CredentialMalformed,
    );
    let groups: &[(ExpectedRefusal, &[RawHeaderCase<'_>])] = &[
        (
            dup_header,
            &[
                (
                    "two_txn_token_headers",
                    &[valid_token.as_bytes(), valid_token.as_bytes()],
                ),
                (
                    "two_txn_token_headers_even_when_unreadable",
                    &[b"\x80canary-raw-header", b""],
                ),
            ],
        ),
        (
            malformed,
            &[
                ("non_utf8_txn_token_header", &[b"\x80\x81canary-non-utf8"]),
                ("empty_txn_token_header", &[b""]),
                (
                    "whitespace_padded_txn_token_header",
                    &[padded_token.as_bytes()],
                ),
            ],
        ),
    ];
    for &(expected, raw_cases) in groups {
        for &(case, raw_values) in raw_cases {
            check_refused(
                verifier,
                case,
                &headers_from_raw(TXN_TOKEN_HEADER, raw_values),
                SYNTHETIC_BEARER,
                expected,
            );
        }
    }
}

fn assert_jose_header_refusals(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    valid_payload: &Value,
) {
    use CallContextVerificationError as Ver;

    let ed_key = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("generate Ed25519");
    let es384_key = generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("generate ES384");

    check_header_refusals(
        verifier,
        key,
        valid_payload,
        ExpectedRefusal::new(
            Ver::MalformedToken,
            "malformed-token",
            FailedCheck::CredentialMalformed,
        ),
        &[
            ("crit_header_refused", header_with("crit", json!(["exp"]))),
            ("b64_header_refused", header_with("b64", json!(false))),
        ],
    );
    check_header_refusals(
        verifier,
        key,
        valid_payload,
        ExpectedRefusal::new(
            Ver::ForbiddenHeaderParameter,
            "forbidden-header-parameter",
            FailedCheck::CredentialMalformed,
        ),
        &[
            (
                "jku_header_refused",
                header_with("jku", json!("https://attacker.example/jwks")),
            ),
            (
                "jwk_header_refused",
                header_with("jwk", json!(key.public())),
            ),
            (
                "x5u_header_refused",
                header_with("x5u", json!("https://attacker.example/cert")),
            ),
            ("x5c_header_refused", header_with("x5c", json!(["AAAA"]))),
        ],
    );
    check_header_refusals(
        verifier,
        key,
        valid_payload,
        ExpectedRefusal::new(
            Ver::InvalidTokenType,
            "invalid-token-type",
            FailedCheck::TokenType,
        ),
        &[
            ("missing_typ", header_without("typ")),
            ("wrong_typ_at_jwt", header_with("typ", json!("at+jwt"))),
            ("wrong_typ_plain_jwt", header_with("typ", json!("JWT"))),
            (
                "wrong_typ_uppercase",
                header_with("typ", json!("TXNTOKEN+JWT")),
            ),
        ],
    );

    let alg_none_token = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header_with("alg", json!("none"))).expect("header")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(valid_payload).expect("payload")),
        URL_SAFE_NO_PAD.encode(b"sig")
    );
    check_token_refusals(
        verifier,
        ExpectedRefusal::new(
            Ver::AlgorithmNotAllowed,
            "algorithm-not-allowed",
            FailedCheck::TokenAlgorithm,
        ),
        &[
            ("alg_none", alg_none_token),
            (
                "alg_eddsa",
                sign_raw_jws(&header_with("alg", json!("EdDSA")), valid_payload, &ed_key),
            ),
            (
                "alg_es384",
                sign_raw_jws(
                    &header_with("alg", json!("ES384")),
                    valid_payload,
                    &es384_key,
                ),
            ),
            (
                "alg_missing",
                sign_raw_jws(&header_without("alg"), valid_payload, key),
            ),
        ],
    );
    check_header_refusals(
        verifier,
        key,
        valid_payload,
        ExpectedRefusal::new(Ver::MissingKeyId, "missing-kid", FailedCheck::TokenKey),
        &[
            ("missing_kid", header_without("kid")),
            ("blank_kid", header_with("kid", json!("   "))),
            ("oversized_kid", header_with("kid", json!("k".repeat(1025)))),
        ],
    );
    check_header_refusals(
        verifier,
        key,
        valid_payload,
        ExpectedRefusal::new(Ver::UnknownKeyId, "unknown-kid", FailedCheck::TokenKey),
        &[(
            "unknown_kid",
            header_with("kid", json!("canary-unknown-kid")),
        )],
    );
}

fn assert_signature_and_payload_refusals(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    valid_token: &str,
    valid_payload: &Value,
) {
    use CallContextVerificationError as Ver;

    let other_key = generate_es256_key("ctx-k1"); // same kid, different key material
    let valid_header = json!({"alg": "ES256", "typ": CALL_CONTEXT_TOKEN_TYPE, "kid": "ctx-k1"});
    let parts: Vec<&str> = valid_token.split('.').collect();

    let mut tampered_claims = direct_page_party_claims();
    tampered_claims.txn = "call-tampered".to_owned();
    let tampered_payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&tampered_claims).expect("serialize tampered claims"));

    let mut missing_txn = valid_payload.clone();
    missing_txn.as_object_mut().expect("object").remove("txn");
    let mut unknown_via = valid_payload.clone();
    unknown_via["rctx"]["via"] = json!("batch");
    let mut run_missing_attempt = serde_json::to_value(scheduled_round_claims()).expect("schedule");
    run_missing_attempt["tctx"]["run"]
        .as_object_mut()
        .expect("run")
        .remove("attempt");
    let dup_payload_json = format!(
        r#"{{"txn":"a","txn":"b","sub":"s","aud":"{TRUST_DOMAIN}","iat":{IAT},"exp":{EXP},"ath":"{}","tctx":{{"audience":"{PRODUCT_AUDIENCE}","actingFor":{{"register":"{PRODUCT_AUDIENCE}","party":"{SYNTHETIC_PARTY}"}}}},"rctx":{{"callerKind":"person","via":"page","signIn":"citizen","signInIssuer":"{SIGN_IN_ISSUER}"}}}}"#,
        expected_ath(SYNTHETIC_BEARER)
    );

    check_token_refusals(
        verifier,
        ExpectedRefusal::new(
            Ver::MalformedToken,
            "malformed-token",
            FailedCheck::CredentialMalformed,
        ),
        &[
            (
                "comma_separated_two_tokens_in_one_header",
                format!("{valid_token},{valid_token}"),
            ),
            (
                "malformed_two_segment_token",
                "eyJhbGciOiJFUzI1NiJ9.e30".to_owned(),
            ),
            (
                "duplicate_header_json_key",
                sign_raw_bytes(
                    br#"{"alg":"ES256","typ":"txntoken+jwt","typ":"txntoken+jwt","kid":"ctx-k1"}"#,
                    &serde_json::to_vec(valid_payload).expect("bytes"),
                    key,
                ),
            ),
        ],
    );
    check_token_refusals(
        verifier,
        ExpectedRefusal::new(
            Ver::SignatureInvalid,
            "signature-invalid",
            FailedCheck::TokenSignature,
        ),
        &[
            (
                "signature_wrong_key_for_kid",
                sign_claims(&direct_page_party_claims(), &other_key),
            ),
            (
                "signature_tampered_payload",
                format!("{}.{}.{}", parts[0], tampered_payload_b64, parts[2]),
            ),
            (
                "signature_truncated",
                format!(
                    "{}.{}.{}",
                    parts[0],
                    parts[1],
                    URL_SAFE_NO_PAD.encode([0_u8; 32])
                ),
            ),
        ],
    );
    check_token_refusals(
        verifier,
        ExpectedRefusal::new(
            Ver::MalformedClaims,
            "malformed-claims",
            FailedCheck::TokenClaims,
        ),
        &[
            (
                "duplicate_payload_json_key",
                sign_raw_bytes(
                    br#"{"alg":"ES256","typ":"txntoken+jwt","kid":"ctx-k1"}"#,
                    dup_payload_json.as_bytes(),
                    key,
                ),
            ),
            (
                "non_object_payload",
                sign_raw_bytes(
                    br#"{"alg":"ES256","typ":"txntoken+jwt","kid":"ctx-k1"}"#,
                    br#"["not","an","object"]"#,
                    key,
                ),
            ),
            (
                "missing_txn_claim",
                sign_raw_jws(&valid_header, &missing_txn, key),
            ),
            (
                "unknown_via_value",
                sign_raw_jws(&valid_header, &unknown_via, key),
            ),
            (
                "run_missing_attempt",
                sign_raw_jws(&valid_header, &run_missing_attempt, key),
            ),
        ],
    );
}

fn assert_claim_and_binding_refusals(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    valid_token: &str,
) {
    use CallContextValidationError as Val;
    use CallContextVerificationError as Ver;

    let refusal = ExpectedRefusal::new;
    let time_err = |err: Val, reason: &'static str| {
        refusal(Ver::InvalidClaims(err), reason, FailedCheck::TokenTime)
    };
    let claim_err = |err: Val, reason: &'static str| {
        refusal(Ver::InvalidClaims(err), reason, FailedCheck::TokenClaims)
    };
    let person_fn_base: fn() -> CallContextClaims = || person_function_claims("fn-1", None, None);

    check_claim_refusals(
        verifier,
        key,
        claim_err(
            Val::DisallowedCallerKindViaPair,
            "disallowed-caller-kind-via",
        ),
        &[
            (
                "disallowed_pair_person_machine",
                direct_page_party_claims,
                |c| c.rctx.via = CallVia::Machine,
            ),
            (
                "disallowed_pair_person_schedule",
                direct_page_party_claims,
                |c| c.rctx.via = CallVia::Schedule,
            ),
            (
                "disallowed_pair_person_webhook",
                direct_page_party_claims,
                |c| c.rctx.via = CallVia::Webhook,
            ),
            ("disallowed_pair_service_page", machine_claims, |c| {
                c.rctx.via = CallVia::Page;
            }),
        ],
    );
    check_claim_refusals(
        verifier,
        key,
        claim_err(Val::PartialFunctionClaims, "partial-function-claims"),
        &[
            (
                "partial_function_claims_missing_declaration_digest",
                person_fn_base,
                |c| c.tctx.declaration_digest = None,
            ),
            (
                "partial_function_claims_only_scope",
                direct_page_party_claims,
                |c| c.scope = Some("fn-1".to_owned()),
            ),
        ],
    );

    let invalid_digest = claim_err(
        Val::InvalidClaimValue("tctx.declarationDigest"),
        "invalid-claim-value",
    );
    let invalid_digest_cases = INVALID_DECLARATION_DIGESTS
        .iter()
        .map(|&(case, bad_digest)| (case, person_fn_base, bad_digest))
        .chain([(
            "bare_hex_declaration_digest_service",
            machine_claims as ClaimsFactory,
            SYNTHETIC_BARE_DIGEST,
        )]);
    for (case, base, bad_digest) in invalid_digest_cases {
        let mut claims = base();
        claims.tctx.declaration_digest = Some(bad_digest.to_owned());
        let token = sign_claims(&claims, key);
        let Err(err) = verifier.verify_optional_header_at(
            &headers_with_txn(&token),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        ) else {
            panic!("case `{case}` must be refused");
        };
        assert_expected_refusal(case, err, invalid_digest, &[bad_digest.trim()]);
    }

    let single_claim_cases: &[(&str, ClaimsFactory, ClaimsMutator, ExpectedRefusal)] = &[
        (
            "expired_beyond_leeway",
            direct_page_party_claims,
            |c| {
                c.iat = NOW - 91;
                c.exp = NOW - 31;
            },
            time_err(Val::Expired, "expired"),
        ),
        (
            "iat_in_future_beyond_leeway",
            direct_page_party_claims,
            |c| {
                c.iat = NOW + 31;
                c.exp = NOW + 91;
            },
            time_err(Val::IssuedInFuture, "issued-in-future"),
        ),
        (
            "nbf_beyond_leeway",
            direct_page_party_claims,
            |c| {
                c.iat = NOW;
                c.exp = NOW + 60;
                c.nbf = Some(NOW + 31);
            },
            time_err(Val::NotYetValid, "not-yet-valid"),
        ),
        (
            "lifetime_61_refused_even_when_fresh",
            direct_page_party_claims,
            |c| {
                c.iat = NOW;
                c.exp = NOW + 61;
            },
            time_err(Val::LifetimeExceedsMaximum, "lifetime-exceeds-maximum"),
        ),
        (
            "lifetime_0_refused_even_when_fresh",
            direct_page_party_claims,
            |c| {
                c.iat = NOW;
                c.exp = NOW;
            },
            time_err(Val::NonPositiveLifetime, "non-positive-lifetime"),
        ),
        (
            "wrong_aud_trust_domain",
            direct_page_party_claims,
            |c| c.aud = "https://other-service.example".to_owned(),
            refusal(
                Ver::TrustDomainMismatch,
                "trust-domain-mismatch",
                FailedCheck::TokenAudience,
            ),
        ),
        (
            "wrong_tctx_audience",
            direct_page_party_claims,
            |c| c.tctx.audience = "https://other-product.example/api".to_owned(),
            refusal(
                Ver::TargetAudienceMismatch,
                "target-audience-mismatch",
                FailedCheck::TokenAudience,
            ),
        ),
        (
            "person_missing_sign_in",
            direct_page_party_claims,
            |c| c.rctx.sign_in = None,
            claim_err(
                Val::MissingRequiredClaim("rctx.signIn"),
                "missing-required-claim",
            ),
        ),
        (
            "person_missing_sign_in_issuer",
            direct_page_party_claims,
            |c| c.rctx.sign_in_issuer = None,
            claim_err(
                Val::MissingRequiredClaim("rctx.signInIssuer"),
                "missing-required-claim",
            ),
        ),
        (
            "person_empty_sign_in_issuer",
            direct_page_party_claims,
            |c| c.rctx.sign_in_issuer = Some(String::new()),
            claim_err(
                Val::InvalidClaimValue("rctx.signInIssuer"),
                "invalid-claim-value",
            ),
        ),
        (
            "schedule_missing_run",
            scheduled_round_claims,
            |c| c.tctx.run = None,
            claim_err(
                Val::MissingRequiredClaim("tctx.run"),
                "missing-required-claim",
            ),
        ),
        (
            "queued_webhook_without_run",
            queued_webhook_claims,
            |c| c.tctx.run = None,
            claim_err(Val::QueuedWebhookMissingRun, "queued-webhook-missing-run"),
        ),
        (
            "inline_webhook_with_run",
            inline_webhook_claims,
            |c| {
                c.tctx.run = Some(RunCorrelation {
                    id: "run-unexpected".to_owned(),
                    step: "step".to_owned(),
                    attempt: 1,
                });
            },
            claim_err(
                Val::InlineWebhookDisallowsRun,
                "inline-webhook-disallows-run",
            ),
        ),
        (
            "service_with_acting_for",
            machine_claims,
            |c| {
                c.tctx.acting_for = Some(ActingForContext {
                    register: PRODUCT_AUDIENCE.to_owned(),
                    party: SYNTHETIC_PARTY.to_owned(),
                });
            },
            claim_err(Val::ActingForRequiresPerson, "acting-for-requires-person"),
        ),
    ];
    for &(case, base, mutate, expected) in single_claim_cases {
        check_claim_refusals(verifier, key, expected, &[(case, base, mutate)]);
    }

    let mut empty_bearer_claims = direct_page_party_claims();
    empty_bearer_claims.ath = expected_ath("");
    let empty_bearer_token = sign_claims(&empty_bearer_claims, key);
    let ath_mismatch = refusal(
        Ver::AccessTokenHashMismatch,
        "ath-mismatch",
        FailedCheck::TokenClaims,
    );
    for (case, token, bearer) in [
        (
            "ath_mismatch_different_bearer",
            valid_token,
            "canary-other-bearer-token",
        ),
        (
            "ath_mismatch_bearer_prefix_included",
            valid_token,
            "Bearer canary.synthetic.bearer-token-value",
        ),
        (
            "ath_mismatch_empty_bearer_never_matches_sha256_empty",
            empty_bearer_token.as_str(),
            "",
        ),
    ] {
        check_refused(
            verifier,
            case,
            &headers_with_txn(token),
            bearer,
            ath_mismatch,
        );
    }
}

#[test]
fn context_refuses_each_invalid_shape() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let valid_token = sign_claims(&direct_page_party_claims(), &key);
    let valid_payload = serde_json::to_value(direct_page_party_claims()).expect("payload");

    assert_header_framing_refusals(&verifier, &valid_token);
    assert_jose_header_refusals(&verifier, &key, &valid_payload);
    assert_signature_and_payload_refusals(&verifier, &key, &valid_token, &valid_payload);
    assert_claim_and_binding_refusals(&verifier, &key, &valid_token);
}

#[test]
fn key_set_and_verifier_configuration_refuses_invalid_inputs_without_leaking_values() {
    let es256 = generate_es256_key("ctx-k1");
    let es256_value = serde_json::to_value(es256.public()).expect("pub");
    let ed25519 = generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("Ed25519");
    let es384 = generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("ES384");

    let mut with_private = es256_value.clone();
    with_private["d"] = json!("canary-private-scalar");
    let mut missing_kid = es256_value.clone();
    missing_kid.as_object_mut().expect("object").remove("kid");
    let mut blank_kid = es256_value.clone();
    blank_kid["kid"] = json!("   ");
    let mut enc_key = es256_value.clone();
    enc_key["use"] = json!("enc");
    let mut bad_ops = es256_value.clone();
    bad_ops["key_ops"] = json!(["encrypt"]);
    let mut mixed_ops = es256_value.clone();
    mixed_ops["key_ops"] = json!(["verify", "encrypt"]);

    let invalid_jwks: Vec<(&str, Vec<u8>, CallContextKeySetError)> = vec![
        (
            "not_json",
            b"not-json".to_vec(),
            CallContextKeySetError::StaticJwks(StaticJwksError::NotJson),
        ),
        (
            "empty_key_set",
            br#"{"keys":[]}"#.to_vec(),
            CallContextKeySetError::StaticJwks(StaticJwksError::Empty),
        ),
        (
            "missing_kid",
            jwks_json_bytes(&[missing_kid]),
            CallContextKeySetError::StaticJwks(StaticJwksError::MissingKeyId { key: 0 }),
        ),
        (
            "duplicate_kid",
            jwks_json_bytes(&[es256_value.clone(), es256_value.clone()]),
            CallContextKeySetError::StaticJwks(StaticJwksError::RepeatedKeyId { key: 1 }),
        ),
        (
            "private_member_d",
            jwks_json_bytes(&[with_private]),
            CallContextKeySetError::StaticJwks(StaticJwksError::PrivateKeyMember {
                key: 0,
                member: "d",
            }),
        ),
        (
            "ed25519_key",
            jwks_bytes(&[ed25519.public()]),
            CallContextKeySetError::UnsupportedKeyAlgorithm { key: 0 },
        ),
        (
            "es384_key",
            jwks_bytes(&[es384.public()]),
            CallContextKeySetError::UnsupportedKeyAlgorithm { key: 0 },
        ),
        (
            "rsa_key",
            br#"{"keys":[{"kty":"RSA","kid":"rsa-1","n":"AQAB","e":"AQAB"}]}"#.to_vec(),
            CallContextKeySetError::UnsupportedKeyAlgorithm { key: 0 },
        ),
        (
            "use_enc",
            jwks_json_bytes(&[enc_key]),
            CallContextKeySetError::InvalidKeyUse { key: 0 },
        ),
        (
            "key_ops_encrypt",
            jwks_json_bytes(&[bad_ops]),
            CallContextKeySetError::InvalidKeyUse { key: 0 },
        ),
        (
            "key_ops_mixed",
            jwks_json_bytes(&[mixed_ops]),
            CallContextKeySetError::InvalidKeyUse { key: 0 },
        ),
        (
            "blank_kid",
            jwks_json_bytes(&[blank_kid]),
            CallContextKeySetError::InvalidKeyId { key: 0 },
        ),
        (
            "invalid_p256_point",
            br#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"bad-pt","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#.to_vec(),
            CallContextKeySetError::InvalidPublicKey { key: 0 },
        ),
    ];

    for (case, bytes, expected) in invalid_jwks {
        let err = CallContextKeySet::from_jwks_bytes(&bytes)
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(err, expected, "case `{case}` wrong error");
        assert!(
            !err.to_string().contains("canary"),
            "case `{case}` leaked secret value into diagnostics"
        );
    }

    // Explicit `use: "sig"` and `key_ops: ["verify"]` load cleanly.
    let mut explicit_verify = es256_value;
    explicit_verify["use"] = json!("sig");
    explicit_verify["key_ops"] = json!(["verify"]);
    let loaded = CallContextKeySet::from_jwks_bytes(&jwks_json_bytes(&[explicit_verify]))
        .expect("explicit sig/verify ES256 key loads");
    assert!(!loaded.is_empty());

    // Invalid trust domain refused without echoing the value.
    let key_set =
        CallContextKeySet::from_jwks_bytes(&jwks_bytes(&[es256.public()])).expect("valid key set");
    for bad_domain in [
        "",
        "   ",
        " https://service.example",
        "https://service.example\ncanary",
    ] {
        let err = CallContextVerifier::new(bad_domain, key_set.clone()).unwrap_err();
        assert_eq!(err, CallContextVerifierConfigError::InvalidTrustDomain);
        assert!(!err.to_string().contains("canary"));
    }
}

#[test]
fn debug_formatting_redacts_sensitive_fields_on_verified_context_and_verifier() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let verifier_debug = format!("{verifier:?}");
    assert!(verifier_debug.contains("key_count: 1"));
    assert!(!verifier_debug.contains(key.x.as_deref().unwrap_or("")));

    let direct = verifier
        .verify_token_at(
            &sign_claims(&direct_page_party_claims(), &key),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("direct verifies");
    let direct_debug = format!("{direct:?}");
    assert!(!direct_debug.contains(SYNTHETIC_PERSON_SUB));
    assert!(!direct_debug.contains(SIGN_IN_ISSUER));
    assert!(!direct_debug.contains(SYNTHETIC_PARTY));
    assert!(direct_debug.contains("<redacted>"));

    let machine = verifier
        .verify_token_at(
            &sign_claims(&machine_claims(), &key),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("machine verifies");
    let machine_debug = format!("{machine:?}");
    assert!(!machine_debug.contains(SYNTHETIC_CLIENT_SUB));
    assert!(machine_debug.contains("<redacted>"));
}

#[test]
fn wall_clock_helpers_verify_fresh_tokens_and_expose_trust_domain() {
    let key = generate_es256_key("ctx-wall-k1");
    let verifier = build_verifier(&[&key]);
    assert_eq!(verifier.trust_domain(), TRUST_DOMAIN);

    let now = chrono::Utc::now().timestamp();
    let mut claims = direct_page_party_claims();
    claims.iat = now - 5;
    claims.exp = now + 55;
    let token = sign_claims(&claims, &key);

    let verified = verifier
        .verify_token(&token, PRODUCT_AUDIENCE, SYNTHETIC_BEARER)
        .expect("fresh token verifies against wall clock");
    assert_eq!(verified.call_id, SYNTHETIC_TXN);

    let verified_header = verifier
        .verify_optional_header(
            &headers_with_txn(&token),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
        )
        .expect("fresh header verifies against wall clock")
        .expect("header present");
    assert_eq!(verified_header, verified);
}

fn acting_for_headers(values: &[&[u8]]) -> HeaderMap {
    headers_from_raw(ACTING_FOR_HEADER, values)
}

fn verify_claims(
    verifier: &CallContextVerifier,
    key: &PrivateJwk,
    claims: &CallContextClaims,
) -> super::VerifiedCallContext {
    verifier
        .verify_token_at(
            &sign_claims(claims, key),
            &claims.tctx.audience,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("synthetic claims verify")
}

fn direct_page_claims_with_party(party: &str) -> CallContextClaims {
    let mut claims = direct_page_party_claims();
    claims.tctx.acting_for = Some(ActingForContext {
        register: PRODUCT_AUDIENCE.to_owned(),
        party: party.to_owned(),
    });
    claims
}

fn documents_party_claims(register: &str) -> CallContextClaims {
    let mut claims = person_function_claims(
        "download-document",
        None,
        Some(ActingForContext {
            register: register.to_owned(),
            party: SYNTHETIC_PARTY.to_owned(),
        }),
    );
    claims.tctx.audience = DOCUMENTS_AUDIENCE.to_owned();
    claims
}

fn check_acting_for_refused(
    context: &super::VerifiedCallContext,
    case: &str,
    headers: &HeaderMap,
    expected_register: &str,
    expected: ExpectedRefusal,
) {
    let Err(err) = context.match_acting_for_header(headers, expected_register) else {
        panic!("case `{case}` must be refused");
    };
    assert_expected_refusal(
        case,
        err,
        expected,
        &[
            SYNTHETIC_OTHER_PARTY,
            SYNTHETIC_HEX_PARTY,
            PRODUCT_AUDIENCE,
            expected_register,
        ],
    );
}

#[test]
fn party_header_differing_from_context_is_invalid() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let token = sign_claims(&direct_page_party_claims(), &key);
    let mut headers = headers_with_txn(&token);
    headers.insert(
        HeaderName::from_static(ACTING_FOR_HEADER),
        HeaderValue::from_static(SYNTHETIC_OTHER_PARTY),
    );

    // Context verification itself remains independent of party header parity.
    let verified = verifier
        .verify_optional_header_at(&headers, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("context verification stays independent")
        .expect("context present");

    check_acting_for_refused(
        &verified,
        "party_header_differing_from_context",
        &headers,
        PRODUCT_AUDIENCE,
        ExpectedRefusal::new(
            CallContextVerificationError::ActingForPartyMismatch,
            "acting-for-party-mismatch",
            FailedCheck::TokenClaims,
        ),
    );
}

#[test]
fn verified_context_party_matching_accepts_both_absent_or_exact_canonical_match() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    // 1. Both absent: person function call without party.
    let person_no_party = verify_claims(
        &verifier,
        &key,
        &person_function_claims("list-items", None, None),
    );
    assert_eq!(
        person_no_party.match_acting_for_header(&HeaderMap::new(), PRODUCT_AUDIENCE),
        Ok(None)
    );

    // 2. Both absent: service call (acting_for always None), and an unrelated
    // Registry-Acting-For-Actor header is not treated as a party header.
    let machine = verify_claims(&verifier, &key, &machine_claims());
    let actor_only = headers_from_raw(ACTING_FOR_ACTOR_HEADER, &[b"stated-actor-subject"]);
    assert_eq!(
        machine.match_acting_for_header(&actor_only, PRODUCT_AUDIENCE),
        Ok(None)
    );

    // 3. Both present and matching on BReg (expected_register == audience),
    // including lowercase hex characters in the canonical UUID.
    let direct = verify_claims(
        &verifier,
        &key,
        &direct_page_claims_with_party(SYNTHETIC_HEX_PARTY),
    );
    let direct_headers = acting_for_headers(&[SYNTHETIC_HEX_PARTY.as_bytes()]);
    assert_eq!(
        direct.match_acting_for_header(&direct_headers, PRODUCT_AUDIENCE),
        Ok(Some(&ActingForContext {
            register: PRODUCT_AUDIENCE.to_owned(),
            party: SYNTHETIC_HEX_PARTY.to_owned(),
        }))
    );

    // 4. Non-BReg product audience (e.g. Document Store) whose expected BReg
    // register differs from the product's own audience succeeds when the
    // expected register matches `tctx.actingFor.register`.
    let docs_context = verify_claims(&verifier, &key, &documents_party_claims(PRODUCT_AUDIENCE));
    let docs_headers = acting_for_headers(&[SYNTHETIC_PARTY.as_bytes()]);
    assert_eq!(
        docs_context.match_acting_for_header(&docs_headers, PRODUCT_AUDIENCE),
        Ok(Some(&ActingForContext {
            register: PRODUCT_AUDIENCE.to_owned(),
            party: SYNTHETIC_PARTY.to_owned(),
        }))
    );
}

#[test]
fn verified_context_party_matching_refuses_one_missing_register_mismatch_and_bad_headers() {
    use CallContextVerificationError as Ver;

    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);

    let with_party = verify_claims(
        &verifier,
        &key,
        &direct_page_claims_with_party(SYNTHETIC_HEX_PARTY),
    );
    let person_without_party = verify_claims(
        &verifier,
        &key,
        &person_function_claims("list-items", None, None),
    );
    let machine_without_party = verify_claims(&verifier, &key, &machine_claims());

    // One missing each way.
    let unexpected = ExpectedRefusal::new(
        Ver::UnexpectedActingForHeader,
        "unexpected-acting-for-header",
        FailedCheck::TokenClaims,
    );
    check_acting_for_refused(
        &person_without_party,
        "header_present_without_person_context_acting_for",
        &acting_for_headers(&[SYNTHETIC_PARTY.as_bytes()]),
        PRODUCT_AUDIENCE,
        unexpected,
    );
    check_acting_for_refused(
        &machine_without_party,
        "header_present_without_service_context_acting_for",
        &acting_for_headers(&[SYNTHETIC_PARTY.as_bytes()]),
        PRODUCT_AUDIENCE,
        unexpected,
    );
    check_acting_for_refused(
        &with_party,
        "context_acting_for_without_party_header",
        &HeaderMap::new(),
        PRODUCT_AUDIENCE,
        ExpectedRefusal::new(
            Ver::MissingActingForHeader,
            "missing-acting-for-header",
            FailedCheck::TokenClaims,
        ),
    );

    // Register mismatch (including trailing slash, case difference, empty
    // expected register, and non-BReg audience mistakenly placed in register).
    let register_mismatch = ExpectedRefusal::new(
        Ver::ActingForRegisterMismatch,
        "acting-for-register-mismatch",
        FailedCheck::TokenAudience,
    );
    let matching_hex_header = acting_for_headers(&[SYNTHETIC_HEX_PARTY.as_bytes()]);
    for (case, expected_register) in [
        (
            "different_breg_audience",
            "https://canary-other-breg.example/api",
        ),
        ("trailing_slash_register", "https://breg.example/api/"),
        ("uppercase_register", "https://BREG.example/api"),
        ("empty_expected_register", ""),
    ] {
        check_acting_for_refused(
            &with_party,
            case,
            &matching_hex_header,
            expected_register,
            register_mismatch,
        );
    }

    let wrong_register_docs =
        verify_claims(&verifier, &key, &documents_party_claims(DOCUMENTS_AUDIENCE));
    check_acting_for_refused(
        &wrong_register_docs,
        "non_breg_audience_in_register_refused_against_expected_breg",
        &acting_for_headers(&[SYNTHETIC_PARTY.as_bytes()]),
        PRODUCT_AUDIENCE,
        register_mismatch,
    );

    // Repeated Registry-Acting-For headers (both with and without context acting_for).
    let duplicate = ExpectedRefusal::new(
        Ver::DuplicateActingForHeader,
        "duplicate-acting-for-header",
        FailedCheck::CredentialMalformed,
    );
    for (case, context, values) in [
        (
            "repeated_identical_party_header_with_context",
            &with_party,
            &[
                SYNTHETIC_HEX_PARTY.as_bytes(),
                SYNTHETIC_HEX_PARTY.as_bytes(),
            ][..],
        ),
        (
            "repeated_unreadable_party_header_with_context",
            &with_party,
            &[b"\x80canary-raw-party".as_slice(), b"".as_slice()][..],
        ),
        (
            "repeated_party_header_without_context",
            &person_without_party,
            &[SYNTHETIC_PARTY.as_bytes(), SYNTHETIC_PARTY.as_bytes()][..],
        ),
    ] {
        check_acting_for_refused(
            context,
            case,
            &acting_for_headers(values),
            PRODUCT_AUDIENCE,
            duplicate,
        );
    }

    // Malformed or non-canonical Registry-Acting-For headers.
    let malformed = ExpectedRefusal::new(
        Ver::MalformedActingForHeader,
        "malformed-acting-for-header",
        FailedCheck::CredentialMalformed,
    );
    let comma_joined = format!("{SYNTHETIC_HEX_PARTY},{SYNTHETIC_HEX_PARTY}");
    let padded = format!(" {SYNTHETIC_HEX_PARTY} ");
    let uppercase = SYNTHETIC_HEX_PARTY.to_ascii_uppercase();
    let non_hyphenated = SYNTHETIC_HEX_PARTY.replace('-', "");
    let braced = format!("{{{SYNTHETIC_HEX_PARTY}}}");
    for (case, context, raw) in [
        (
            "non_utf8_party_header",
            &with_party,
            b"\x80\x81canary".as_slice(),
        ),
        ("empty_party_header", &with_party, b"".as_slice()),
        ("blank_party_header", &with_party, b"   ".as_slice()),
        (
            "whitespace_padded_party_header",
            &with_party,
            padded.as_bytes(),
        ),
        (
            "comma_separated_party_headers",
            &with_party,
            comma_joined.as_bytes(),
        ),
        (
            "non_uuid_party_header",
            &with_party,
            b"canary-not-a-uuid".as_slice(),
        ),
        (
            "uppercase_uuid_party_header",
            &with_party,
            uppercase.as_bytes(),
        ),
        (
            "non_hyphenated_uuid_party_header",
            &with_party,
            non_hyphenated.as_bytes(),
        ),
        ("braced_uuid_party_header", &with_party, braced.as_bytes()),
        (
            "malformed_party_header_without_context",
            &person_without_party,
            b"canary-not-a-uuid".as_slice(),
        ),
        (
            "non_utf8_party_header_without_context",
            &person_without_party,
            b"\x80\x81canary".as_slice(),
        ),
    ] {
        check_acting_for_refused(
            context,
            case,
            &acting_for_headers(&[raw]),
            PRODUCT_AUDIENCE,
            malformed,
        );
    }
}
