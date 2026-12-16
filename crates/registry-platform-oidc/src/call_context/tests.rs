// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};

use super::verification::tests::{build_verifier, generate_es256_key, sign_claims, sign_raw_bytes};
use super::{
    access_token_hash, validate_lifetime, ActingForContext, CallContextCallerKind,
    CallContextClaims, CallContextValidationError, CallContextVerificationError as Ver, CallVia,
    RequesterContext, RunCorrelation, ScheduleContext, TransactionContext, WebhookContext,
    WebhookDelivery, CALL_CONTEXT_CLOCK_LEEWAY_SECS, MAX_CALL_CONTEXT_LIFETIME_SECS,
};

const SYNTHETIC_TXN: &str = "call-0123456789abcdef";
const SYNTHETIC_PERSON_SUB: &str = "synthetic-person-subject-01";
const SYNTHETIC_CLIENT_SUB: &str = "synthetic-machine-client-01";
const SYNTHETIC_INLINE_WEBHOOK_SUB: &str =
    "urn:registry:service:permits-portal:function:intake-hook";
const SYNTHETIC_TRUST_DOMAIN: &str = "https://service.example";
const SYNTHETIC_ATH: &str = "synthetic-base64url-sha256-ath";
const SYNTHETIC_AUDIENCE: &str = "https://breg.example/api";
const SYNTHETIC_COORDINATOR_AUDIENCE: &str = "https://coordinator.example/api";
const SYNTHETIC_ISSUER: &str = "https://issuer.example";
const DOCUMENTS_AUDIENCE: &str = "https://documents.example/api";
const SYNTHETIC_BEARER: &str = "canary.synthetic.bearer";
pub(super) const SYNTHETIC_BARE_DIGEST: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(super) const SYNTHETIC_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(super) const INVALID_DECLARATION_DIGESTS: &[(&str, &str)] = &[
    ("bare_hex_declaration_digest", SYNTHETIC_BARE_DIGEST),
    (
        "uppercase_hex_declaration_digest",
        "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
    (
        "uppercase_prefix_declaration_digest",
        "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
    (
        "short_declaration_digest",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
    ),
    (
        "long_declaration_digest",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
    ),
    (
        "non_hex_declaration_digest",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
    ),
    (
        "other_prefix_declaration_digest",
        "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
    (
        "leading_space_declaration_digest",
        " sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ),
    (
        "trailing_space_declaration_digest",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ",
    ),
    ("canary_non_hex_declaration_digest", "sha256:canary-not-hex"),
    ("blank_declaration_digest", "   "),
    ("empty_declaration_digest", ""),
];
const SYNTHETIC_PARTY: &str = "00000000-0000-4000-8000-000000000001";
const SYNTHETIC_OCCURRENCE: &str = "2026-12-14T09:00:00Z";
const SYNTHETIC_IAT: i64 = 1_765_700_000;
const SYNTHETIC_EXP: i64 = 1_765_700_060;

fn synthetic_acting_for() -> ActingForContext {
    ActingForContext {
        register: SYNTHETIC_AUDIENCE.to_owned(),
        party: SYNTHETIC_PARTY.to_owned(),
    }
}

fn synthetic_run(id: &str, step: &str, attempt: u32) -> RunCorrelation {
    RunCorrelation {
        id: id.to_owned(),
        step: step.to_owned(),
        attempt,
    }
}

fn base_claims(sub: &str, caller_kind: CallContextCallerKind, via: CallVia) -> CallContextClaims {
    CallContextClaims {
        txn: SYNTHETIC_TXN.to_owned(),
        sub: sub.to_owned(),
        aud: SYNTHETIC_TRUST_DOMAIN.to_owned(),
        iat: SYNTHETIC_IAT,
        exp: SYNTHETIC_EXP,
        nbf: None,
        ath: SYNTHETIC_ATH.to_owned(),
        scope: None,
        req_wl: None,
        tctx: TransactionContext {
            audience: SYNTHETIC_AUDIENCE.to_owned(),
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
            caller_role: None,
        },
    }
}

fn with_function_claims(mut claims: CallContextClaims, function_id: &str) -> CallContextClaims {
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
    claims.tctx.acting_for = Some(synthetic_acting_for());
    claims.rctx.sign_in = Some("citizen".to_owned());
    claims.rctx.sign_in_issuer = Some(SYNTHETIC_ISSUER.to_owned());
    claims
}

fn documents_party_claims() -> CallContextClaims {
    let mut claims = direct_page_party_claims();
    claims.tctx.audience = DOCUMENTS_AUDIENCE.to_owned();
    claims.ath = access_token_hash(SYNTHETIC_BEARER);
    claims
}

fn person_function_as_caller_claims(function_id: &str) -> CallContextClaims {
    let mut claims = with_function_claims(
        base_claims(
            SYNTHETIC_PERSON_SUB,
            CallContextCallerKind::Person,
            CallVia::Page,
        ),
        function_id,
    );
    claims.rctx.sign_in = Some("citizen".to_owned());
    claims.rctx.sign_in_issuer = Some(SYNTHETIC_ISSUER.to_owned());
    claims
}

fn person_function_as_service_claims(function_id: &str) -> CallContextClaims {
    let mut claims = person_function_as_caller_claims(function_id);
    claims.tctx.service_role = Some("lookup".to_owned());
    claims
}

fn machine_claims() -> CallContextClaims {
    with_function_claims(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Machine,
        ),
        "sync-records",
    )
}

fn coordinator_claims() -> CallContextClaims {
    let mut claims = with_function_claims(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Coordinator,
        ),
        "issue-certificate",
    );
    claims.tctx.run = Some(synthetic_run("run-synthetic-01", "verify_record", 2));
    claims
}

fn scheduled_round_claims() -> CallContextClaims {
    let mut claims = with_function_claims(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Schedule,
        ),
        "nightly-sweep",
    );
    claims.tctx.run = Some(synthetic_run("run-schedule-01", "sweep", 1));
    claims
}

fn queued_webhook_claims() -> CallContextClaims {
    let mut claims = with_function_claims(
        base_claims(
            SYNTHETIC_CLIENT_SUB,
            CallContextCallerKind::Service,
            CallVia::Webhook,
        ),
        "process-event",
    );
    claims.tctx.run = Some(synthetic_run("run-webhook-01", "dispatch", 1));
    claims.tctx.webhook = Some(WebhookContext {
        event_id: "evt-synthetic-01".to_owned(),
        delivery: WebhookDelivery::Queued,
    });
    claims
}

fn inline_webhook_claims() -> CallContextClaims {
    let mut claims = with_function_claims(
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
    claims
}

fn assert_wire_round_trip(claims: &CallContextClaims, expected_json: &Value) {
    let serialized = serde_json::to_value(claims).expect("serialize call context claims");
    assert_eq!(serialized, *expected_json);
    assert!(
        serialized.get("iss").is_none(),
        "call context claims must never emit iss"
    );

    let deserialized: CallContextClaims =
        serde_json::from_value(expected_json.clone()).expect("deserialize call context claims");
    assert_eq!(deserialized, *claims);
}

type ClaimsMutator = fn(&mut CallContextClaims);

fn assert_refused(
    case: &str,
    mut claims: CallContextClaims,
    mutate: impl FnOnce(&mut CallContextClaims),
    expected: CallContextValidationError,
) {
    mutate(&mut claims);
    let Err(actual) = claims.validate_structure() else {
        panic!("case `{case}` must be refused");
    };
    assert_eq!(actual, expected, "case `{case}` returned wrong error");
    assert!(
        !actual.reason().is_empty(),
        "case `{case}` must expose a non-empty reason"
    );
    let formatted = format!("{actual} {actual:?} {}", actual.reason());
    assert!(
        !formatted.contains("canary"),
        "case `{case}` leaked a claim value into diagnostics: {formatted}"
    );
}

#[test]
fn forwarded_context_verifies_without_a_bearer_and_keeps_every_other_check() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let claims = documents_party_claims();
    let token = sign_claims(&claims, &key);
    let verify = |token: &str| verifier.verify_forwarded_token_at(token, SYNTHETIC_EXP + 30);
    let context: super::ForwardedCallContext = verify(&token).expect("within clock leeway");
    context
        .match_mandate_request(
            SYNTHETIC_AUDIENCE,
            SYNTHETIC_ISSUER,
            SYNTHETIC_PERSON_SUB,
            SYNTHETIC_PARTY,
        )
        .expect("the register differs from the original bearer audience");
    assert_eq!(context.call_id(), SYNTHETIC_TXN);
    assert_eq!(context.sign_in(), Some("citizen"));
    assert_eq!(context.function(), None);
    let debug = format!("{context:?}");
    for value in [
        SYNTHETIC_TXN,
        "citizen",
        SYNTHETIC_PERSON_SUB,
        SYNTHETIC_ISSUER,
        SYNTHETIC_PARTY,
        &claims.ath,
        &token,
    ] {
        assert!(!debug.contains(value));
    }

    assert_eq!(verify("invalid").unwrap_err(), Ver::MalformedToken);
    let header = json!({"alg": "ES256", "typ": super::CALL_CONTEXT_TOKEN_TYPE, "kid": "ctx-k1"});
    let payload = serde_json::to_string(&claims).expect("serialize claims");
    for (field, value, expected) in [
        ("jwk", json!({}), Ver::ForbiddenHeaderParameter),
        ("typ", json!("JWT"), Ver::InvalidTokenType),
        ("alg", json!("ES384"), Ver::AlgorithmNotAllowed),
        ("kid", json!(""), Ver::MissingKeyId),
    ] {
        let mut modified = header.clone();
        modified[field] = value;
        let token = sign_raw_bytes(modified.to_string().as_bytes(), payload.as_bytes(), &key);
        assert_eq!(verify(&token).unwrap_err(), expected);
    }
    // A permissive parser would silently select the second subject.
    let duplicate = payload.replacen('{', r#"{"sub":"other","#, 1);
    let token = sign_raw_bytes(header.to_string().as_bytes(), duplicate.as_bytes(), &key);
    assert_eq!(verify(&token).unwrap_err(), Ver::MalformedClaims);
    let mut blank = claims.clone();
    blank.ath.clear();
    assert_eq!(
        verify(&sign_claims(&blank, &key)).unwrap_err(),
        Ver::InvalidClaims(CallContextValidationError::InvalidClaimValue("ath"))
    );
    let mut blank = claims.clone();
    blank.tctx.audience.clear();
    assert_eq!(
        verify(&sign_claims(&blank, &key)).unwrap_err(),
        Ver::InvalidClaims(CallContextValidationError::InvalidClaimValue(
            "tctx.audience"
        ))
    );
    let mut overlong = claims;
    overlong.exp += 1;
    assert_eq!(
        verify(&sign_claims(&overlong, &key)).unwrap_err(),
        Ver::InvalidClaims(CallContextValidationError::LifetimeExceedsMaximum)
    );
}

#[test]
fn forwarded_person_function_exposes_audit_facts_and_redacts_debug() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let function = "download-document";
    let claims = with_function_claims(documents_party_claims(), function);
    let token = sign_claims(&claims, &key);
    let context = verifier
        .verify_forwarded_token_at(&token, SYNTHETIC_IAT)
        .unwrap();
    context
        .match_mandate_request(
            SYNTHETIC_AUDIENCE,
            SYNTHETIC_ISSUER,
            SYNTHETIC_PERSON_SUB,
            SYNTHETIC_PARTY,
        )
        .unwrap();
    assert_eq!(context.call_id(), SYNTHETIC_TXN);
    assert_eq!(context.sign_in(), Some("citizen"));
    assert_eq!(context.function(), Some((function, SYNTHETIC_DIGEST)));
    let debug = format!("{context:?}");
    for value in [
        SYNTHETIC_TXN,
        "citizen",
        function,
        SYNTHETIC_DIGEST,
        SYNTHETIC_PERSON_SUB,
        SYNTHETIC_PARTY,
        SYNTHETIC_ISSUER,
        &claims.ath,
        &token,
    ] {
        assert!(!debug.contains(value));
    }
}

#[test]
fn forwarded_context_refuses_a_bad_signature_unknown_key_wrong_trust_domain_and_expiry() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let claims = documents_party_claims();
    let mut wrong_domain = claims.clone();
    wrong_domain.aud = DOCUMENTS_AUDIENCE.to_owned();
    for (signer, payload, now, expected) in [
        (
            &generate_es256_key("ctx-k1"),
            &claims,
            SYNTHETIC_IAT,
            Ver::SignatureInvalid,
        ),
        (
            &generate_es256_key("ctx-k2"),
            &claims,
            SYNTHETIC_IAT,
            Ver::UnknownKeyId,
        ),
        (&key, &wrong_domain, SYNTHETIC_IAT, Ver::TrustDomainMismatch),
        (
            &key,
            &claims,
            SYNTHETIC_EXP + 31,
            Ver::InvalidClaims(CallContextValidationError::Expired),
        ),
    ] {
        let token = sign_claims(payload, signer);
        assert_eq!(
            verifier.verify_forwarded_token_at(&token, now).unwrap_err(),
            expected
        );
    }
}

#[test]
fn forwarded_context_must_state_a_person_this_register_this_party_and_this_actor() {
    use registry_platform_authcommon::FailedCheck;

    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let claims = documents_party_claims();
    let other_party = "00000000-0000-4000-8000-000000000002";
    let check =
        |claims: &CallContextClaims, register: &str, issuer: &str, subject: &str, party: &str| {
            let token = sign_claims(claims, &key);
            verifier
                .verify_forwarded_token_at(&token, SYNTHETIC_IAT)?
                .match_mandate_request(register, issuer, subject, party)
        };
    let register = SYNTHETIC_AUDIENCE;
    let issuer = SYNTHETIC_ISSUER;
    let subject = SYNTHETIC_PERSON_SUB;
    let party = SYNTHETIC_PARTY;
    let no_party = person_function_as_caller_claims("download-document");
    let mut invalid_page = claims.clone();
    invalid_page.tctx.acting_for = None;
    assert_eq!(
        check(&invalid_page, register, issuer, subject, party),
        Err(Ver::InvalidClaims(
            CallContextValidationError::MissingRequiredClaim("tctx.actingFor")
        ))
    );
    for (result, expected, reason) in [
        (
            check(&machine_claims(), register, issuer, subject, party),
            Ver::ForwardedCallerNotPerson,
            "forwarded-caller-not-person",
        ),
        (
            check(&no_party, register, issuer, subject, party),
            Ver::ForwardedPartyMissing,
            "forwarded-party-missing",
        ),
        (
            check(&claims, DOCUMENTS_AUDIENCE, issuer, subject, other_party),
            Ver::ActingForRegisterMismatch,
            "acting-for-register-mismatch",
        ),
        (
            check(&claims, register, issuer, "other", other_party),
            Ver::ActingForPartyMismatch,
            "acting-for-party-mismatch",
        ),
        (
            check(&claims, register, issuer, "other", party),
            Ver::ForwardedActorMismatch,
            "forwarded-actor-mismatch",
        ),
        (
            check(&claims, register, SYNTHETIC_TRUST_DOMAIN, subject, party),
            Ver::ForwardedActorMismatch,
            "forwarded-actor-mismatch",
        ),
    ] {
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.reason(), reason);
        assert_eq!(error.code(), "call-context.invalid");
        assert_eq!(error.http_status(), 400);
        assert_eq!(
            error.failed_check(),
            if expected == Ver::ActingForRegisterMismatch {
                FailedCheck::TokenAudience
            } else {
                FailedCheck::TokenClaims
            }
        );
        let diagnostic = format!("{error} {error:?}");
        for value in [
            issuer,
            subject,
            party,
            other_party,
            register,
            SYNTHETIC_CLIENT_SUB,
        ] {
            assert!(!diagnostic.contains(value));
        }
    }
}

#[test]
fn direct_verification_still_requires_the_bearer_hash_and_the_audience() {
    let key = generate_es256_key("ctx-k1");
    let verifier = build_verifier(&[&key]);
    let token = sign_claims(&documents_party_claims(), &key);
    let verify = |audience: &str, bearer: &str| {
        verifier.verify_token_at(&token, audience, bearer, SYNTHETIC_IAT)
    };
    verify(DOCUMENTS_AUDIENCE, SYNTHETIC_BEARER).expect("direct context matches");
    for bearer in ["", "other", "invalid bearer"] {
        assert_eq!(
            verify(DOCUMENTS_AUDIENCE, bearer),
            Err(Ver::AccessTokenHashMismatch)
        );
    }
    for bearer in [SYNTHETIC_BEARER, "other"] {
        assert_eq!(
            verify(SYNTHETIC_AUDIENCE, bearer),
            Err(Ver::TargetAudienceMismatch)
        );
    }
}

#[test]
fn direct_page_call_with_party_round_trips_exact_json() {
    let claims = direct_page_party_claims();

    let expected = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "actingFor": {
                "register": SYNTHETIC_AUDIENCE,
                "party": SYNTHETIC_PARTY
            }
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER
        }
    });

    assert_wire_round_trip(&claims, &expected);
}

#[test]
fn person_function_as_caller_round_trips_exact_json() {
    let without_party = person_function_as_caller_claims("renew-permit");

    let expected_without_party = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "renew-permit",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER
        }
    });

    assert_wire_round_trip(&without_party, &expected_without_party);

    let mut with_party = without_party;
    with_party.tctx.acting_for = Some(synthetic_acting_for());

    let expected_with_party = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "renew-permit",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "actingFor": {
                "register": SYNTHETIC_AUDIENCE,
                "party": SYNTHETIC_PARTY
            }
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER
        }
    });

    assert_wire_round_trip(&with_party, &expected_with_party);
}

#[test]
fn person_function_as_service_round_trips_exact_json() {
    let ordinary_service_call = person_function_as_service_claims("submit-application");

    let expected_ordinary = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "submit-application",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "serviceRole": "lookup"
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER
        }
    });

    assert_wire_round_trip(&ordinary_service_call, &expected_ordinary);

    let mut coordinator_start_with_party = ordinary_service_call;
    coordinator_start_with_party.tctx.audience = SYNTHETIC_COORDINATOR_AUDIENCE.to_owned();
    coordinator_start_with_party.tctx.acting_for = Some(synthetic_acting_for());

    let expected_coordinator_start = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "submit-application",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_COORDINATOR_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "serviceRole": "lookup",
            "actingFor": {
                "register": SYNTHETIC_AUDIENCE,
                "party": SYNTHETIC_PARTY
            }
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER
        }
    });

    assert_wire_round_trip(&coordinator_start_with_party, &expected_coordinator_start);
}

#[test]
fn machine_call_round_trips_exact_json() {
    let without_role = machine_claims();

    let expected_without_role = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "sync-records",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST
        },
        "rctx": {
            "callerKind": "service",
            "via": "machine"
        }
    });

    assert_wire_round_trip(&without_role, &expected_without_role);

    let mut with_role = without_role;
    with_role.rctx.caller_role = Some("batch-importer".to_owned());

    let expected_with_role = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "sync-records",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST
        },
        "rctx": {
            "callerKind": "service",
            "via": "machine",
            "callerRole": "batch-importer"
        }
    });

    assert_wire_round_trip(&with_role, &expected_with_role);

    let mut with_both_roles = with_role;
    with_both_roles.tctx.service_role = Some("lookup".to_owned());

    let expected_with_both_roles = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "sync-records",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "serviceRole": "lookup"
        },
        "rctx": {
            "callerKind": "service",
            "via": "machine",
            "callerRole": "batch-importer"
        }
    });

    assert_wire_round_trip(&with_both_roles, &expected_with_both_roles);
}

#[test]
fn coordinator_step_round_trips_exact_json() {
    let claims = coordinator_claims();

    let expected = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "issue-certificate",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "run": {
                "id": "run-synthetic-01",
                "step": "verify_record",
                "attempt": 2
            }
        },
        "rctx": {
            "callerKind": "service",
            "via": "coordinator"
        }
    });

    assert_wire_round_trip(&claims, &expected);
}

#[test]
fn scheduled_round_round_trips_exact_json() {
    let without_occurrence = scheduled_round_claims();

    let expected_without_occurrence = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "nightly-sweep",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "run": {
                "id": "run-schedule-01",
                "step": "sweep",
                "attempt": 1
            }
        },
        "rctx": {
            "callerKind": "service",
            "via": "schedule"
        }
    });

    assert_wire_round_trip(&without_occurrence, &expected_without_occurrence);

    let mut with_occurrence = without_occurrence;
    with_occurrence.tctx.schedule = Some(ScheduleContext {
        occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
    });

    let expected_with_occurrence = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "nightly-sweep",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "run": {
                "id": "run-schedule-01",
                "step": "sweep",
                "attempt": 1
            },
            "schedule": {
                "occurrence": SYNTHETIC_OCCURRENCE
            }
        },
        "rctx": {
            "callerKind": "service",
            "via": "schedule"
        }
    });

    assert_wire_round_trip(&with_occurrence, &expected_with_occurrence);
}

#[test]
fn queued_webhook_round_trips_exact_json() {
    let claims = queued_webhook_claims();

    let expected = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_CLIENT_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "process-event",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "run": {
                "id": "run-webhook-01",
                "step": "dispatch",
                "attempt": 1
            },
            "webhook": {
                "eventId": "evt-synthetic-01",
                "delivery": "queued"
            }
        },
        "rctx": {
            "callerKind": "service",
            "via": "webhook"
        }
    });

    assert_wire_round_trip(&claims, &expected);
}

#[test]
fn inline_webhook_round_trips_exact_json() {
    let claims = inline_webhook_claims();

    let expected = json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_INLINE_WEBHOOK_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "intake-hook",
        "req_wl": "permits-portal",
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "webhook": {
                "eventId": "evt-synthetic-02",
                "delivery": "inline"
            }
        },
        "rctx": {
            "callerKind": "service",
            "via": "webhook"
        }
    });

    assert_wire_round_trip(&claims, &expected);
}

#[test]
fn rejects_unknown_enum_values() {
    for bad_caller_kind in ["human", "agent", "Person", ""] {
        let payload = json!({
            "txn": SYNTHETIC_TXN,
            "sub": SYNTHETIC_CLIENT_SUB,
            "aud": SYNTHETIC_TRUST_DOMAIN,
            "iat": SYNTHETIC_IAT,
            "exp": SYNTHETIC_EXP,
            "ath": SYNTHETIC_ATH,
            "tctx": { "audience": SYNTHETIC_AUDIENCE },
            "rctx": { "callerKind": bad_caller_kind, "via": "machine" }
        });
        let error = serde_json::from_value::<CallContextClaims>(payload)
            .expect_err("unknown rctx.callerKind must be rejected");
        assert!(
            error.to_string().contains("unknown variant"),
            "unexpected error for callerKind {bad_caller_kind:?}: {error}"
        );
    }

    for bad_via in ["public", "cron", "api", "Page", ""] {
        let payload = json!({
            "txn": SYNTHETIC_TXN,
            "sub": SYNTHETIC_CLIENT_SUB,
            "aud": SYNTHETIC_TRUST_DOMAIN,
            "iat": SYNTHETIC_IAT,
            "exp": SYNTHETIC_EXP,
            "ath": SYNTHETIC_ATH,
            "tctx": { "audience": SYNTHETIC_AUDIENCE },
            "rctx": { "callerKind": "service", "via": bad_via }
        });
        let error = serde_json::from_value::<CallContextClaims>(payload)
            .expect_err("unknown rctx.via must be rejected");
        assert!(
            error.to_string().contains("unknown variant"),
            "unexpected error for via {bad_via:?}: {error}"
        );
    }

    for bad_delivery in ["async", "direct", "Queued", ""] {
        let payload = json!({
            "txn": SYNTHETIC_TXN,
            "sub": SYNTHETIC_CLIENT_SUB,
            "aud": SYNTHETIC_TRUST_DOMAIN,
            "iat": SYNTHETIC_IAT,
            "exp": SYNTHETIC_EXP,
            "ath": SYNTHETIC_ATH,
            "tctx": {
                "audience": SYNTHETIC_AUDIENCE,
                "webhook": {
                    "eventId": "evt-synthetic-03",
                    "delivery": bad_delivery
                }
            },
            "rctx": { "callerKind": "service", "via": "webhook" }
        });
        let error = serde_json::from_value::<CallContextClaims>(payload)
            .expect_err("unknown tctx.webhook.delivery must be rejected");
        assert!(
            error.to_string().contains("unknown variant"),
            "unexpected error for delivery {bad_delivery:?}: {error}"
        );
    }
}

#[test]
fn accepts_unknown_claims_and_never_emits_iss() {
    let incoming = json!({
        "iss": "https://unexpected.example",
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": SYNTHETIC_TRUST_DOMAIN,
        "iat": SYNTHETIC_IAT,
        "exp": SYNTHETIC_EXP,
        "ath": SYNTHETIC_ATH,
        "scope": "renew-permit",
        "req_wl": "permits-portal",
        "futureTopLevel": { "nested": true },
        "tctx": {
            "audience": SYNTHETIC_AUDIENCE,
            "declarationDigest": SYNTHETIC_DIGEST,
            "run": {
                "id": "run-synthetic-02",
                "step": "step-1",
                "attempt": 1,
                "futureRunField": "ignored"
            },
            "schedule": {
                "occurrence": SYNTHETIC_OCCURRENCE,
                "futureScheduleField": "ignored"
            },
            "webhook": {
                "eventId": "evt-synthetic-04",
                "delivery": "queued",
                "futureWebhookField": "ignored"
            },
            "actingFor": {
                "register": SYNTHETIC_AUDIENCE,
                "party": SYNTHETIC_PARTY,
                "futureActingForField": "ignored"
            },
            "futureTctxField": 42
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SYNTHETIC_ISSUER,
            "futureRctxField": ["ignored"]
        }
    });

    let parsed: CallContextClaims =
        serde_json::from_value(incoming).expect("unknown claims must be accepted");

    assert_eq!(parsed.txn, SYNTHETIC_TXN);
    assert_eq!(parsed.req_wl.as_deref(), Some("permits-portal"));
    assert_eq!(parsed.rctx.caller_kind, CallContextCallerKind::Person);
    assert_eq!(parsed.rctx.via, CallVia::Page);

    let reserialized = serde_json::to_value(&parsed).expect("reserialize call context claims");
    assert!(
        reserialized.get("iss").is_none(),
        "iss must never be emitted even if present in ignored input"
    );
    assert!(reserialized.get("futureTopLevel").is_none());
    assert!(reserialized["tctx"].get("futureTctxField").is_none());
    assert!(reserialized["rctx"].get("futureRctxField").is_none());
}

#[test]
fn closed_enum_as_str_matches_wire_spellings() {
    for (variant, expected) in [
        (CallContextCallerKind::Person, "person"),
        (CallContextCallerKind::Service, "service"),
    ] {
        assert_eq!(variant.as_str(), expected);
        assert_eq!(serde_json::to_value(variant).unwrap(), json!(expected));
    }

    for (variant, expected) in [
        (CallVia::Page, "page"),
        (CallVia::Machine, "machine"),
        (CallVia::Coordinator, "coordinator"),
        (CallVia::Schedule, "schedule"),
        (CallVia::Webhook, "webhook"),
    ] {
        assert_eq!(variant.as_str(), expected);
        assert_eq!(serde_json::to_value(variant).unwrap(), json!(expected));
    }

    for (variant, expected) in [
        (WebhookDelivery::Queued, "queued"),
        (WebhookDelivery::Inline, "inline"),
    ] {
        assert_eq!(variant.as_str(), expected);
        assert_eq!(serde_json::to_value(variant).unwrap(), json!(expected));
    }
}

#[test]
fn debug_redacts_subject_bearer_hash_and_party() {
    let claims = direct_page_party_claims();

    let debug_claims = format!("{claims:?}");
    assert!(!debug_claims.contains(SYNTHETIC_PERSON_SUB));
    assert!(!debug_claims.contains(SYNTHETIC_ATH));
    assert!(!debug_claims.contains(SYNTHETIC_PARTY));

    let debug_acting_for = format!("{:?}", claims.tctx.acting_for.as_ref().unwrap());
    assert!(!debug_acting_for.contains(SYNTHETIC_PARTY));
}

#[test]
fn admissible_rows_pass_structural_validation() {
    let rows: [(&str, CallContextClaims, ClaimsMutator); 26] = [
        (
            "direct page call with party",
            direct_page_party_claims(),
            |_| {},
        ),
        (
            "person function asCaller without party",
            person_function_as_caller_claims("renew-permit"),
            |_| {},
        ),
        (
            "person function asCaller with party",
            person_function_as_caller_claims("renew-permit"),
            |c| c.tctx.acting_for = Some(synthetic_acting_for()),
        ),
        (
            "person function asService without party",
            person_function_as_service_claims("submit-application"),
            |_| {},
        ),
        (
            "person function asService with party",
            person_function_as_service_claims("submit-application"),
            |c| {
                c.tctx.audience = SYNTHETIC_COORDINATOR_AUDIENCE.to_owned();
                c.tctx.acting_for = Some(synthetic_acting_for());
            },
        ),
        ("machine call without roles", machine_claims(), |_| {}),
        ("machine call with callerRole only", machine_claims(), |c| {
            c.rctx.caller_role = Some("batch-importer".to_owned());
        }),
        (
            "machine call with serviceRole only",
            machine_claims(),
            |c| {
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "machine call with callerRole and serviceRole",
            machine_claims(),
            |c| {
                c.rctx.caller_role = Some("batch-importer".to_owned());
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "coordinator step without roles",
            coordinator_claims(),
            |_| {},
        ),
        (
            "coordinator step with callerRole only",
            coordinator_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
            },
        ),
        (
            "coordinator step with serviceRole only",
            coordinator_claims(),
            |c| {
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "coordinator step with callerRole and serviceRole",
            coordinator_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "scheduled round without occurrence or roles",
            scheduled_round_claims(),
            |_| {},
        ),
        (
            "scheduled round with callerRole only",
            scheduled_round_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
            },
        ),
        (
            "scheduled round with serviceRole only",
            scheduled_round_claims(),
            |c| {
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "scheduled round with callerRole and serviceRole",
            scheduled_round_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "scheduled round with Z occurrence",
            scheduled_round_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
        ),
        (
            "scheduled round with fractional UTC occurrence",
            scheduled_round_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: "2026-12-14T09:00:00.250Z".to_owned(),
                });
            },
        ),
        (
            "scheduled round with +00:00 UTC occurrence",
            scheduled_round_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: "2026-12-14T09:00:00+00:00".to_owned(),
                });
            },
        ),
        (
            "queued webhook without roles",
            queued_webhook_claims(),
            |_| {},
        ),
        (
            "queued webhook with callerRole only",
            queued_webhook_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
            },
        ),
        (
            "queued webhook with serviceRole only",
            queued_webhook_claims(),
            |c| {
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "queued webhook with callerRole and serviceRole",
            queued_webhook_claims(),
            |c| {
                c.rctx.caller_role = Some("runner-role".to_owned());
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
        (
            "inline webhook without roles",
            inline_webhook_claims(),
            |_| {},
        ),
        (
            "inline webhook with serviceRole",
            inline_webhook_claims(),
            |c| {
                c.tctx.service_role = Some("lookup".to_owned());
            },
        ),
    ];

    for (case, mut claims, mutate) in rows {
        mutate(&mut claims);
        assert_eq!(
            claims.validate_structure(),
            Ok(()),
            "admissible row `{case}` must pass structural validation"
        );
    }
}

#[test]
fn disallowed_caller_kind_via_pairs_are_refused() {
    let cases: [(&str, CallContextClaims, ClaimsMutator); 5] = [
        ("person with machine", machine_claims(), |c| {
            c.rctx.caller_kind = CallContextCallerKind::Person;
        }),
        ("person with coordinator", coordinator_claims(), |c| {
            c.rctx.caller_kind = CallContextCallerKind::Person;
        }),
        ("person with schedule", scheduled_round_claims(), |c| {
            c.rctx.caller_kind = CallContextCallerKind::Person;
        }),
        ("person with webhook", queued_webhook_claims(), |c| {
            c.rctx.caller_kind = CallContextCallerKind::Person;
        }),
        (
            "service with page",
            person_function_as_caller_claims("renew-permit"),
            |c| {
                c.rctx.caller_kind = CallContextCallerKind::Service;
                c.rctx.sign_in = None;
                c.rctx.sign_in_issuer = None;
            },
        ),
    ];

    for (case, claims, mutate) in cases {
        assert_refused(
            case,
            claims,
            mutate,
            CallContextValidationError::DisallowedCallerKindViaPair,
        );
    }
}

#[test]
fn partial_and_missing_function_claims_are_refused() {
    for (label, has_scope, has_req_wl, has_digest) in [
        ("only scope", true, false, false),
        ("only req_wl", false, true, false),
        ("only declarationDigest", false, false, true),
        (
            "scope and req_wl without declarationDigest",
            true,
            true,
            false,
        ),
        (
            "scope and declarationDigest without req_wl",
            true,
            false,
            true,
        ),
        (
            "req_wl and declarationDigest without scope",
            false,
            true,
            true,
        ),
    ] {
        assert_refused(
            label,
            person_function_as_caller_claims("renew-permit"),
            |c| {
                if !has_scope {
                    c.scope = None;
                }
                if !has_req_wl {
                    c.req_wl = None;
                }
                if !has_digest {
                    c.tctx.declaration_digest = None;
                }
            },
            CallContextValidationError::PartialFunctionClaims,
        );
    }

    assert_refused(
        "machine missing declarationDigest",
        machine_claims(),
        |c| c.tctx.declaration_digest = None,
        CallContextValidationError::PartialFunctionClaims,
    );

    for (label, claims) in [
        ("machine missing function claims", machine_claims()),
        ("coordinator missing function claims", coordinator_claims()),
        ("schedule missing function claims", scheduled_round_claims()),
        (
            "queued webhook missing function claims",
            queued_webhook_claims(),
        ),
        (
            "inline webhook missing function claims",
            inline_webhook_claims(),
        ),
    ] {
        assert_refused(
            label,
            claims,
            |c| {
                c.scope = None;
                c.req_wl = None;
                c.tctx.declaration_digest = None;
            },
            CallContextValidationError::MissingFunctionClaims,
        );
    }
}

#[test]
fn page_sign_in_direct_party_and_optional_field_rules_are_enforced() {
    let direct_cases: [(&str, ClaimsMutator, CallContextValidationError); 8] = [
        (
            "direct page call without party",
            |c| c.tctx.acting_for = None,
            CallContextValidationError::MissingRequiredClaim("tctx.actingFor"),
        ),
        (
            "direct page call missing signIn",
            |c| c.rctx.sign_in = None,
            CallContextValidationError::MissingRequiredClaim("rctx.signIn"),
        ),
        (
            "direct page call missing signInIssuer",
            |c| c.rctx.sign_in_issuer = None,
            CallContextValidationError::MissingRequiredClaim("rctx.signInIssuer"),
        ),
        (
            "direct page call with serviceRole",
            |c| c.tctx.service_role = Some("lookup".to_owned()),
            CallContextValidationError::DisallowedClaim("tctx.serviceRole"),
        ),
        (
            "direct page call with run",
            |c| c.tctx.run = Some(synthetic_run("run-1", "step-1", 1)),
            CallContextValidationError::DisallowedClaim("tctx.run"),
        ),
        (
            "direct page call with schedule",
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
        (
            "direct page call with webhook",
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: "evt-1".to_owned(),
                    delivery: WebhookDelivery::Inline,
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.webhook"),
        ),
        (
            "direct page call with callerRole",
            |c| c.rctx.caller_role = Some("batch-importer".to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.callerRole"),
        ),
    ];

    for (case, mutate, expected) in direct_cases {
        assert_refused(case, direct_page_party_claims(), mutate, expected);
    }

    let function_cases: [(&str, ClaimsMutator, CallContextValidationError); 6] = [
        (
            "person function missing signIn",
            |c| c.rctx.sign_in = None,
            CallContextValidationError::MissingRequiredClaim("rctx.signIn"),
        ),
        (
            "person function missing signInIssuer",
            |c| c.rctx.sign_in_issuer = None,
            CallContextValidationError::MissingRequiredClaim("rctx.signInIssuer"),
        ),
        (
            "person function with run",
            |c| c.tctx.run = Some(synthetic_run("run-1", "step-1", 1)),
            CallContextValidationError::DisallowedClaim("tctx.run"),
        ),
        (
            "person function with schedule",
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
        (
            "person function with webhook",
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: "evt-1".to_owned(),
                    delivery: WebhookDelivery::Inline,
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.webhook"),
        ),
        (
            "person function with callerRole",
            |c| c.rctx.caller_role = Some("batch-importer".to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.callerRole"),
        ),
    ];

    for (case, mutate, expected) in function_cases {
        assert_refused(
            case,
            person_function_as_caller_claims("renew-permit"),
            mutate,
            expected,
        );
    }
}

#[test]
fn acting_for_is_confined_to_person_calls() {
    for (label, claims) in [
        ("machine with actingFor", machine_claims()),
        ("coordinator with actingFor", coordinator_claims()),
        ("schedule with actingFor", scheduled_round_claims()),
        ("queued webhook with actingFor", queued_webhook_claims()),
        ("inline webhook with actingFor", inline_webhook_claims()),
    ] {
        assert_refused(
            label,
            claims,
            |c| c.tctx.acting_for = Some(synthetic_acting_for()),
            CallContextValidationError::ActingForRequiresPerson,
        );
    }
}

#[test]
fn machine_coordinator_schedule_and_webhook_combinations_are_enforced() {
    let cases: [(
        &str,
        CallContextClaims,
        ClaimsMutator,
        CallContextValidationError,
    ); 19] = [
        (
            "machine with run",
            machine_claims(),
            |c| c.tctx.run = Some(synthetic_run("run-1", "step-1", 1)),
            CallContextValidationError::DisallowedClaim("tctx.run"),
        ),
        (
            "machine with schedule",
            machine_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
        (
            "machine with webhook",
            machine_claims(),
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: "evt-1".to_owned(),
                    delivery: WebhookDelivery::Inline,
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.webhook"),
        ),
        (
            "machine with signIn",
            machine_claims(),
            |c| c.rctx.sign_in = Some("citizen".to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.signIn"),
        ),
        (
            "machine with signInIssuer",
            machine_claims(),
            |c| c.rctx.sign_in_issuer = Some(SYNTHETIC_ISSUER.to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.signInIssuer"),
        ),
        (
            "coordinator without run",
            coordinator_claims(),
            |c| c.tctx.run = None,
            CallContextValidationError::MissingRequiredClaim("tctx.run"),
        ),
        (
            "coordinator with schedule",
            coordinator_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
        (
            "coordinator with webhook",
            coordinator_claims(),
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: "evt-1".to_owned(),
                    delivery: WebhookDelivery::Queued,
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.webhook"),
        ),
        (
            "coordinator with signIn",
            coordinator_claims(),
            |c| c.rctx.sign_in = Some("citizen".to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.signIn"),
        ),
        (
            "schedule without run",
            scheduled_round_claims(),
            |c| c.tctx.run = None,
            CallContextValidationError::MissingRequiredClaim("tctx.run"),
        ),
        (
            "schedule with webhook",
            scheduled_round_claims(),
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: "evt-1".to_owned(),
                    delivery: WebhookDelivery::Queued,
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.webhook"),
        ),
        (
            "schedule with signInIssuer",
            scheduled_round_claims(),
            |c| c.rctx.sign_in_issuer = Some(SYNTHETIC_ISSUER.to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.signInIssuer"),
        ),
        (
            "webhook missing tctx.webhook",
            queued_webhook_claims(),
            |c| c.tctx.webhook = None,
            CallContextValidationError::MissingRequiredClaim("tctx.webhook"),
        ),
        (
            "queued webhook without run",
            queued_webhook_claims(),
            |c| c.tctx.run = None,
            CallContextValidationError::QueuedWebhookMissingRun,
        ),
        (
            "inline webhook with run",
            inline_webhook_claims(),
            |c| c.tctx.run = Some(synthetic_run("run-webhook-02", "dispatch", 1)),
            CallContextValidationError::InlineWebhookDisallowsRun,
        ),
        (
            "queued webhook with schedule",
            queued_webhook_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
        (
            "inline webhook with callerRole",
            inline_webhook_claims(),
            |c| c.rctx.caller_role = Some("batch-importer".to_owned()),
            CallContextValidationError::DisallowedClaim("rctx.callerRole"),
        ),
        (
            "inline webhook with callerRole and serviceRole",
            inline_webhook_claims(),
            |c| {
                c.rctx.caller_role = Some("batch-importer".to_owned());
                c.tctx.service_role = Some("lookup".to_owned());
            },
            CallContextValidationError::DisallowedClaim("rctx.callerRole"),
        ),
        (
            "inline webhook with schedule",
            inline_webhook_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                });
            },
            CallContextValidationError::DisallowedClaim("tctx.schedule"),
        ),
    ];

    for (case, claims, mutate, expected) in cases {
        assert_refused(case, claims, mutate, expected);
    }
}

#[test]
fn invalid_claim_values_are_refused_with_value_free_errors() {
    let cases: [(&str, CallContextClaims, ClaimsMutator, &'static str); 25] = [
        (
            "blank txn",
            direct_page_party_claims(),
            |c| c.txn = "   ".to_owned(),
            "txn",
        ),
        (
            "control char in sub",
            direct_page_party_claims(),
            |c| c.sub = "canary-secret-sub\n".to_owned(),
            "sub",
        ),
        (
            "empty aud",
            direct_page_party_claims(),
            |c| c.aud = String::new(),
            "aud",
        ),
        (
            "control char in ath",
            direct_page_party_claims(),
            |c| c.ath = "canary-bearer-hash\r".to_owned(),
            "ath",
        ),
        (
            "blank tctx.audience",
            direct_page_party_claims(),
            |c| c.tctx.audience = " ".to_owned(),
            "tctx.audience",
        ),
        (
            "empty scope",
            person_function_as_caller_claims("renew-permit"),
            |c| c.scope = Some(String::new()),
            "scope",
        ),
        (
            "blank req_wl",
            person_function_as_caller_claims("renew-permit"),
            |c| c.req_wl = Some("  ".to_owned()),
            "req_wl",
        ),
        (
            "control char in declarationDigest",
            person_function_as_caller_claims("renew-permit"),
            |c| c.tctx.declaration_digest = Some("canary-digest\0".to_owned()),
            "tctx.declarationDigest",
        ),
        (
            "empty serviceRole on person function",
            person_function_as_service_claims("submit-application"),
            |c| c.tctx.service_role = Some(String::new()),
            "tctx.serviceRole",
        ),
        (
            "blank serviceRole on machine",
            machine_claims(),
            |c| c.tctx.service_role = Some("   ".to_owned()),
            "tctx.serviceRole",
        ),
        (
            "control char in serviceRole on coordinator",
            coordinator_claims(),
            |c| c.tctx.service_role = Some("canary-service-role\n".to_owned()),
            "tctx.serviceRole",
        ),
        (
            "empty serviceRole on schedule",
            scheduled_round_claims(),
            |c| c.tctx.service_role = Some(String::new()),
            "tctx.serviceRole",
        ),
        (
            "blank serviceRole on queued webhook",
            queued_webhook_claims(),
            |c| c.tctx.service_role = Some(" ".to_owned()),
            "tctx.serviceRole",
        ),
        (
            "control char in serviceRole on inline webhook",
            inline_webhook_claims(),
            |c| c.tctx.service_role = Some("canary-inline-role\t".to_owned()),
            "tctx.serviceRole",
        ),
        (
            "blank signIn",
            direct_page_party_claims(),
            |c| c.rctx.sign_in = Some(" ".to_owned()),
            "rctx.signIn",
        ),
        (
            "control char in signInIssuer",
            direct_page_party_claims(),
            |c| c.rctx.sign_in_issuer = Some("https://canary.example\n".to_owned()),
            "rctx.signInIssuer",
        ),
        (
            "empty callerRole on machine",
            machine_claims(),
            |c| c.rctx.caller_role = Some(String::new()),
            "rctx.callerRole",
        ),
        (
            "blank callerRole on coordinator",
            coordinator_claims(),
            |c| c.rctx.caller_role = Some("  ".to_owned()),
            "rctx.callerRole",
        ),
        (
            "control char in callerRole on schedule",
            scheduled_round_claims(),
            |c| c.rctx.caller_role = Some("canary-caller-role\r".to_owned()),
            "rctx.callerRole",
        ),
        (
            "empty callerRole on queued webhook",
            queued_webhook_claims(),
            |c| c.rctx.caller_role = Some(String::new()),
            "rctx.callerRole",
        ),
        (
            "empty run.id",
            coordinator_claims(),
            |c| c.tctx.run = Some(synthetic_run("", "verify_record", 1)),
            "tctx.run.id",
        ),
        (
            "blank run.step",
            coordinator_claims(),
            |c| c.tctx.run = Some(synthetic_run("run-1", "   ", 1)),
            "tctx.run.step",
        ),
        (
            "zero run.attempt",
            coordinator_claims(),
            |c| c.tctx.run = Some(synthetic_run("run-1", "verify_record", 0)),
            "tctx.run.attempt",
        ),
        (
            "empty webhook.eventId",
            inline_webhook_claims(),
            |c| {
                c.tctx.webhook = Some(WebhookContext {
                    event_id: String::new(),
                    delivery: WebhookDelivery::Inline,
                });
            },
            "tctx.webhook.eventId",
        ),
        (
            "empty actingFor.register",
            direct_page_party_claims(),
            |c| {
                c.tctx.acting_for = Some(ActingForContext {
                    register: String::new(),
                    party: SYNTHETIC_PARTY.to_owned(),
                });
            },
            "tctx.actingFor.register",
        ),
    ];

    for (case, claims, mutate, field) in cases {
        assert_refused(
            case,
            claims,
            mutate,
            CallContextValidationError::InvalidClaimValue(field),
        );
    }

    for &(case, bad_digest) in INVALID_DECLARATION_DIGESTS {
        let mut claims = person_function_as_caller_claims("renew-permit");
        claims.tctx.declaration_digest = Some(bad_digest.to_owned());
        let err = claims
            .validate_structure()
            .expect_err("malformed declarationDigest must be refused");
        assert_eq!(
            err,
            CallContextValidationError::InvalidClaimValue("tctx.declarationDigest"),
            "case `{case}` returned wrong error"
        );
        assert_eq!(err.reason(), "invalid-claim-value", "case `{case}` reason");
        let formatted = format!("{err} {err:?} {}", err.reason());
        let trimmed = bad_digest.trim();
        assert!(
            !formatted.contains("canary") && (trimmed.is_empty() || !formatted.contains(trimmed)),
            "case `{case}` leaked value into diagnostics: {formatted}"
        );
    }

    for bad_party in [
        "00000000-0000-4000-8000-00000000000A",
        "00000000000040008000000000000001",
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        "{00000000-0000-4000-8000-000000000001}",
        "canary-not-a-uuid",
        "",
    ] {
        assert_refused(
            "non-canonical party UUID",
            direct_page_party_claims(),
            |c| {
                c.tctx.acting_for = Some(ActingForContext {
                    register: SYNTHETIC_AUDIENCE.to_owned(),
                    party: bad_party.to_owned(),
                });
            },
            CallContextValidationError::InvalidClaimValue("tctx.actingFor.party"),
        );
    }

    for bad_occurrence in [
        "2026-12-14T09:00:00+02:00",
        "2026-12-14T09:00:00-05:00",
        "2026-12-14T09:00:00-00:00",
        "2026-12-14 09:00:00Z",
        "2026-12-14t09:00:00z",
        "2026-13-40T09:00:00Z",
        "canary-not-rfc3339",
        "",
    ] {
        assert_refused(
            "invalid schedule occurrence",
            scheduled_round_claims(),
            |c| {
                c.tctx.schedule = Some(ScheduleContext {
                    occurrence: bad_occurrence.to_owned(),
                });
            },
            CallContextValidationError::InvalidClaimValue("tctx.schedule.occurrence"),
        );
    }
}

#[test]
fn bare_hex_declaration_digest_is_invalid() {
    for (case, base) in [
        (
            "person function bare hex declarationDigest",
            person_function_as_caller_claims("renew-permit"),
        ),
        (
            "machine function bare hex declarationDigest",
            machine_claims(),
        ),
    ] {
        let mut canonical = base.clone();
        canonical.tctx.declaration_digest = Some(format!("sha256:{SYNTHETIC_BARE_DIGEST}"));
        assert_eq!(
            canonical.validate_structure(),
            Ok(()),
            "canonical sha256:-prefixed digest must pass for `{case}`"
        );
        assert_eq!(
            canonical.validate_at(SYNTHETIC_IAT + 30),
            Ok(()),
            "canonical sha256:-prefixed digest must pass validate_at for `{case}`"
        );
        let serialized = serde_json::to_value(&canonical).expect("serialize canonical claims");
        assert_eq!(
            serialized["tctx"]["declarationDigest"].as_str(),
            Some(SYNTHETIC_DIGEST),
            "canonical sha256:-prefixed digest must be preserved on the wire"
        );

        let mut bare = base;
        bare.tctx.declaration_digest = Some(SYNTHETIC_BARE_DIGEST.to_owned());
        for err in [
            bare.validate_structure()
                .expect_err("bare hex declarationDigest must fail validate_structure"),
            bare.validate_at(SYNTHETIC_IAT + 30)
                .expect_err("bare hex declarationDigest must fail validate_at"),
        ] {
            assert_eq!(
                err,
                CallContextValidationError::InvalidClaimValue("tctx.declarationDigest"),
                "case `{case}` returned wrong error"
            );
            assert_eq!(err.reason(), "invalid-claim-value", "case `{case}` reason");
            let formatted = format!("{err} {err:?} {}", err.reason());
            assert!(
                !formatted.contains(SYNTHETIC_BARE_DIGEST),
                "case `{case}` leaked bare digest into diagnostics: {formatted}"
            );
        }
    }
}

#[test]
fn unknown_claims_do_not_fail_structural_validation() {
    let payloads = [
        (
            "person function with actingFor and unknown claims",
            json!({
                "iss": "https://unexpected.example",
                "txn": SYNTHETIC_TXN,
                "sub": SYNTHETIC_PERSON_SUB,
                "aud": SYNTHETIC_TRUST_DOMAIN,
                "iat": SYNTHETIC_IAT,
                "exp": SYNTHETIC_EXP,
                "ath": SYNTHETIC_ATH,
                "scope": "renew-permit",
                "req_wl": "permits-portal",
                "futureTopLevel": { "nested": true },
                "tctx": {
                    "audience": SYNTHETIC_AUDIENCE,
                    "declarationDigest": SYNTHETIC_DIGEST,
                    "actingFor": {
                        "register": SYNTHETIC_AUDIENCE,
                        "party": SYNTHETIC_PARTY,
                        "futureActingForField": "ignored"
                    },
                    "futureTctxField": 42
                },
                "rctx": {
                    "callerKind": "person",
                    "via": "page",
                    "signIn": "citizen",
                    "signInIssuer": SYNTHETIC_ISSUER,
                    "futureRctxField": ["ignored"]
                }
            }),
        ),
        (
            "scheduled round with unknown claims",
            json!({
                "txn": SYNTHETIC_TXN,
                "sub": SYNTHETIC_CLIENT_SUB,
                "aud": SYNTHETIC_TRUST_DOMAIN,
                "iat": SYNTHETIC_IAT,
                "exp": SYNTHETIC_EXP,
                "ath": SYNTHETIC_ATH,
                "scope": "nightly-sweep",
                "req_wl": "permits-portal",
                "futureTopLevel": "ignored",
                "tctx": {
                    "audience": SYNTHETIC_AUDIENCE,
                    "declarationDigest": SYNTHETIC_DIGEST,
                    "run": {
                        "id": "run-schedule-01",
                        "step": "sweep",
                        "attempt": 1,
                        "futureRunField": "ignored"
                    },
                    "schedule": {
                        "occurrence": SYNTHETIC_OCCURRENCE,
                        "futureScheduleField": "ignored"
                    },
                    "futureTctxField": true
                },
                "rctx": {
                    "callerKind": "service",
                    "via": "schedule",
                    "futureRctxField": "ignored"
                }
            }),
        ),
        (
            "queued webhook with unknown claims",
            json!({
                "txn": SYNTHETIC_TXN,
                "sub": SYNTHETIC_CLIENT_SUB,
                "aud": SYNTHETIC_TRUST_DOMAIN,
                "iat": SYNTHETIC_IAT,
                "exp": SYNTHETIC_EXP,
                "ath": SYNTHETIC_ATH,
                "scope": "process-event",
                "req_wl": "permits-portal",
                "tctx": {
                    "audience": SYNTHETIC_AUDIENCE,
                    "declarationDigest": SYNTHETIC_DIGEST,
                    "run": {
                        "id": "run-webhook-01",
                        "step": "dispatch",
                        "attempt": 1,
                        "futureRunField": 1
                    },
                    "webhook": {
                        "eventId": "evt-synthetic-01",
                        "delivery": "queued",
                        "futureWebhookField": "ignored"
                    }
                },
                "rctx": {
                    "callerKind": "service",
                    "via": "webhook",
                    "futureRctxField": 99
                }
            }),
        ),
    ];

    for (case, payload) in payloads {
        let parsed: CallContextClaims = serde_json::from_value(payload).unwrap_or_else(|error| {
            panic!("case `{case}` must deserialize with unknown claims: {error}")
        });
        assert_eq!(
            parsed.validate_structure(),
            Ok(()),
            "case `{case}` must pass structural validation after ignoring unknown claims"
        );
    }
}

#[test]
fn validation_error_metadata_is_stable_and_value_free() {
    let errors = [
        (
            CallContextValidationError::InvalidClaimValue("txn"),
            "invalid-claim-value",
        ),
        (
            CallContextValidationError::DisallowedCallerKindViaPair,
            "disallowed-caller-kind-via",
        ),
        (
            CallContextValidationError::PartialFunctionClaims,
            "partial-function-claims",
        ),
        (
            CallContextValidationError::MissingFunctionClaims,
            "missing-function-claims",
        ),
        (
            CallContextValidationError::MissingRequiredClaim("rctx.signIn"),
            "missing-required-claim",
        ),
        (
            CallContextValidationError::DisallowedClaim("tctx.run"),
            "disallowed-claim",
        ),
        (
            CallContextValidationError::ActingForRequiresPerson,
            "acting-for-requires-person",
        ),
        (
            CallContextValidationError::QueuedWebhookMissingRun,
            "queued-webhook-missing-run",
        ),
        (
            CallContextValidationError::InlineWebhookDisallowsRun,
            "inline-webhook-disallows-run",
        ),
        (
            CallContextValidationError::NonPositiveLifetime,
            "non-positive-lifetime",
        ),
        (
            CallContextValidationError::LifetimeExceedsMaximum,
            "lifetime-exceeds-maximum",
        ),
        (CallContextValidationError::Expired, "expired"),
        (
            CallContextValidationError::IssuedInFuture,
            "issued-in-future",
        ),
        (CallContextValidationError::NotYetValid, "not-yet-valid"),
    ];

    for (error, expected_reason) in errors {
        assert_eq!(error.reason(), expected_reason);
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn lifetime_bounds_accept_positive_durations_up_to_maximum_without_clock_check() {
    assert_eq!(MAX_CALL_CONTEXT_LIFETIME_SECS, 60);

    let cases = [
        ("60 second maximum", SYNTHETIC_IAT, SYNTHETIC_IAT + 60),
        ("1 second minimum", SYNTHETIC_IAT, SYNTHETIC_IAT + 1),
        ("30 second interior", SYNTHETIC_IAT, SYNTHETIC_IAT + 30),
        // Far-past and far-future synthetic timestamps still pass structural
        // validation because clock-based expiry is checked separately.
        ("far past 60 second duration", 1_000, 1_060),
        (
            "far future 60 second duration",
            4_000_000_000,
            4_000_000_060,
        ),
        ("crossing zero 60 second duration", -30, 30),
        ("crossing zero 1 second duration", -1, 0),
        ("i64::MIN plus 1 second", i64::MIN, i64::MIN + 1),
        ("i64::MIN plus 60 seconds", i64::MIN, i64::MIN + 60),
        ("i64::MAX minus 1 second", i64::MAX - 1, i64::MAX),
        ("i64::MAX minus 60 seconds", i64::MAX - 60, i64::MAX),
    ];

    for (case, iat, exp) in cases {
        assert_eq!(validate_lifetime(iat, exp), Ok(()), "case `{case}`");
        for mut claims in [direct_page_party_claims(), machine_claims()] {
            claims.iat = iat;
            claims.exp = exp;
            assert_eq!(claims.validate_structure(), Ok(()), "case `{case}`");
        }
    }
}

#[test]
fn lifetime_bounds_refuse_excessive_zero_negative_and_overflow_with_value_free_reasons() {
    type LifetimeCase = (&'static str, i64, i64);

    let groups: [(CallContextValidationError, &str, &[LifetimeCase]); 2] = [
        (
            CallContextValidationError::LifetimeExceedsMaximum,
            "lifetime-exceeds-maximum",
            &[
                ("61 second lifetime", SYNTHETIC_IAT, SYNTHETIC_IAT + 61),
                (
                    "3600 second superseded lifetime",
                    SYNTHETIC_IAT,
                    SYNTHETIC_IAT + 3_600,
                ),
                ("61 seconds above i64::MIN", i64::MIN, i64::MIN + 61),
                ("61 seconds below i64::MAX", i64::MAX - 61, i64::MAX),
                ("positive overflow from i64::MIN to 0", i64::MIN, 0),
                ("positive overflow from -1 to i64::MAX", -1, i64::MAX),
                (
                    "positive overflow from i64::MIN to i64::MAX",
                    i64::MIN,
                    i64::MAX,
                ),
            ],
        ),
        (
            CallContextValidationError::NonPositiveLifetime,
            "non-positive-lifetime",
            &[
                (
                    "zero lifetime at synthetic timestamp",
                    SYNTHETIC_IAT,
                    SYNTHETIC_IAT,
                ),
                ("zero lifetime at epoch", 0, 0),
                ("zero lifetime at i64::MIN", i64::MIN, i64::MIN),
                ("zero lifetime at i64::MAX", i64::MAX, i64::MAX),
                (
                    "negative 1 second lifetime",
                    SYNTHETIC_IAT,
                    SYNTHETIC_IAT - 1,
                ),
                (
                    "negative 60 second lifetime",
                    SYNTHETIC_IAT,
                    SYNTHETIC_IAT - 60,
                ),
                ("negative overflow from 1 to i64::MIN", 1, i64::MIN),
                ("negative overflow from i64::MAX to -1", i64::MAX, -1),
                (
                    "negative overflow from i64::MAX to i64::MIN",
                    i64::MAX,
                    i64::MIN,
                ),
            ],
        ),
    ];

    for (expected_error, expected_reason, cases) in groups {
        for &(case, iat, exp) in cases {
            let err = validate_lifetime(iat, exp)
                .expect_err("validate_lifetime must refuse out-of-range lifetime");
            assert_eq!(err, expected_error, "case `{case}`");
            assert_eq!(err.reason(), expected_reason, "case `{case}`");

            let formatted = format!("{err} {err:?} {}", err.reason());
            for timestamp in [iat, exp] {
                if timestamp.unsigned_abs() >= 1_000 {
                    assert!(
                        !formatted.contains(&timestamp.to_string()),
                        "case `{case}` leaked timestamp into diagnostics: {formatted}"
                    );
                }
            }

            for claims in [direct_page_party_claims(), coordinator_claims()] {
                assert_refused(
                    case,
                    claims,
                    |c| {
                        c.iat = iat;
                        c.exp = exp;
                    },
                    expected_error,
                );
            }
        }
    }
}

#[test]
fn optional_nbf_is_absent_by_default_and_round_trips_when_present() {
    let absent = direct_page_party_claims();
    assert_eq!(absent.nbf, None);
    let serialized_absent = serde_json::to_value(&absent).expect("serialize claims without nbf");
    assert!(
        serialized_absent.get("nbf").is_none(),
        "issued wire must omit nbf when absent"
    );
    let parsed_absent: CallContextClaims =
        serde_json::from_value(serialized_absent).expect("deserialize claims without nbf");
    assert_eq!(parsed_absent.nbf, None);

    let mut with_nbf = machine_claims();
    let mut expected = serde_json::to_value(&with_nbf).expect("serialize machine fixture");
    expected["nbf"] = json!(SYNTHETIC_IAT);
    with_nbf.nbf = Some(SYNTHETIC_IAT);

    assert_wire_round_trip(&with_nbf, &expected);
    assert_eq!(with_nbf.validate_structure(), Ok(()));
}

#[test]
fn clock_rules_enforce_fixed_leeway_and_strict_lifetime_without_leaking_timestamps() {
    assert_eq!(CALL_CONTEXT_CLOCK_LEEWAY_SECS, 30);

    const NOW: i64 = SYNTHETIC_IAT + 100;
    type ClockCase = (&'static str, i64, i64, Option<i64>, i64);

    let accepted: &[ClockCase] = &[
        (
            "expired_at_leeway_boundary_accepted",
            NOW - 90,
            NOW - 30,
            None,
            NOW,
        ),
        (
            "expired_within_leeway_accepted",
            NOW - 89,
            NOW - 29,
            None,
            NOW,
        ),
        (
            "iat_in_future_at_leeway_boundary_accepted",
            NOW + 30,
            NOW + 90,
            None,
            NOW,
        ),
        (
            "iat_in_future_within_leeway_accepted",
            NOW + 29,
            NOW + 89,
            None,
            NOW,
        ),
        (
            "nbf_at_leeway_boundary_accepted",
            NOW,
            NOW + 60,
            Some(NOW + 30),
            NOW,
        ),
        (
            "nbf_within_leeway_accepted",
            NOW,
            NOW + 60,
            Some(NOW + 29),
            NOW,
        ),
        (
            "nbf_in_past_accepted",
            NOW - 30,
            NOW + 30,
            Some(NOW - 60),
            NOW,
        ),
        ("lifetime_1_fresh_accepted", NOW, NOW + 1, None, NOW),
        ("lifetime_60_fresh_accepted", NOW, NOW + 60, None, NOW),
        (
            "extrema_i64_min_fresh_accepted",
            i64::MIN,
            i64::MIN + 60,
            None,
            i64::MIN,
        ),
        (
            "extrema_i64_min_iat_and_nbf_at_leeway_accepted",
            i64::MIN + 30,
            i64::MIN + 90,
            Some(i64::MIN + 30),
            i64::MIN,
        ),
        (
            "extrema_i64_min_expired_at_leeway_accepted",
            i64::MIN,
            i64::MIN + 60,
            Some(i64::MIN),
            i64::MIN + 90,
        ),
        (
            "extrema_i64_max_fresh_accepted",
            i64::MAX - 60,
            i64::MAX,
            Some(i64::MAX),
            i64::MAX,
        ),
        (
            "extrema_i64_max_expired_at_leeway_accepted",
            i64::MAX - 90,
            i64::MAX - 30,
            Some(i64::MIN),
            i64::MAX,
        ),
        (
            "extrema_i64_max_iat_at_leeway_accepted",
            i64::MAX - 1,
            i64::MAX,
            Some(i64::MAX - 1),
            i64::MAX - 31,
        ),
        (
            "extrema_i64_max_nbf_at_leeway_accepted",
            i64::MAX - 30,
            i64::MAX,
            Some(i64::MAX),
            i64::MAX - 30,
        ),
        (
            "extrema_crossing_zero_at_leeway_accepted",
            -30,
            30,
            Some(30),
            0,
        ),
    ];

    for &(case, iat, exp, nbf, now) in accepted {
        for mut claims in [direct_page_party_claims(), machine_claims()] {
            claims.iat = iat;
            claims.exp = exp;
            claims.nbf = nbf;
            assert_eq!(claims.validate_at(now), Ok(()), "case `{case}`");
        }
    }

    let refused: [(CallContextValidationError, &[ClockCase]); 5] = [
        (
            CallContextValidationError::Expired,
            &[
                ("expired_beyond_leeway", NOW - 91, NOW - 31, None, NOW),
                (
                    "extrema_i64_min_expired_beyond_leeway_refused",
                    i64::MIN,
                    i64::MIN + 60,
                    None,
                    i64::MIN + 91,
                ),
                (
                    "extrema_i64_min_to_max_expired_refused",
                    i64::MIN,
                    i64::MIN + 60,
                    None,
                    i64::MAX,
                ),
                (
                    "extrema_i64_max_expired_beyond_leeway_refused",
                    i64::MAX - 91,
                    i64::MAX - 31,
                    None,
                    i64::MAX,
                ),
            ],
        ),
        (
            CallContextValidationError::IssuedInFuture,
            &[
                ("iat_in_future_beyond_leeway", NOW + 31, NOW + 91, None, NOW),
                (
                    "extrema_i64_min_iat_beyond_leeway_refused",
                    i64::MIN + 31,
                    i64::MIN + 91,
                    None,
                    i64::MIN,
                ),
                (
                    "extrema_i64_max_iat_beyond_leeway_refused",
                    i64::MAX - 1,
                    i64::MAX,
                    None,
                    i64::MAX - 32,
                ),
                (
                    "extrema_i64_max_iat_from_min_now_refused",
                    i64::MAX - 60,
                    i64::MAX,
                    None,
                    i64::MIN,
                ),
            ],
        ),
        (
            CallContextValidationError::NotYetValid,
            &[
                ("nbf_beyond_leeway", NOW, NOW + 60, Some(NOW + 31), NOW),
                (
                    "extrema_i64_min_nbf_beyond_leeway_refused",
                    i64::MIN,
                    i64::MIN + 60,
                    Some(i64::MIN + 31),
                    i64::MIN,
                ),
                (
                    "extrema_i64_max_nbf_beyond_leeway_refused",
                    i64::MAX - 60,
                    i64::MAX,
                    Some(i64::MAX),
                    i64::MAX - 31,
                ),
                (
                    "extrema_i64_max_nbf_from_min_now_refused",
                    i64::MIN,
                    i64::MIN + 60,
                    Some(i64::MAX),
                    i64::MIN,
                ),
            ],
        ),
        (
            CallContextValidationError::LifetimeExceedsMaximum,
            &[
                (
                    "lifetime_61_refused_even_when_fresh",
                    NOW,
                    NOW + 61,
                    None,
                    NOW,
                ),
                (
                    "extrema_positive_lifetime_overflow_refused_when_fresh",
                    i64::MIN,
                    i64::MAX,
                    None,
                    0,
                ),
            ],
        ),
        (
            CallContextValidationError::NonPositiveLifetime,
            &[
                ("lifetime_0_refused_even_when_fresh", NOW, NOW, None, NOW),
                (
                    "extrema_negative_lifetime_overflow_refused_when_fresh",
                    i64::MAX,
                    i64::MIN,
                    None,
                    0,
                ),
            ],
        ),
    ];

    for (expected_error, cases) in refused {
        for &(case, iat, exp, nbf, now) in cases {
            for mut claims in [direct_page_party_claims(), coordinator_claims()] {
                claims.iat = iat;
                claims.exp = exp;
                claims.nbf = nbf;
                let err = claims
                    .validate_at(now)
                    .expect_err("validate_at must refuse invalid clock or lifetime state");
                assert_eq!(err, expected_error, "case `{case}`");

                let formatted = format!("{err} {err:?} {}", err.reason());
                for timestamp in [Some(iat), Some(exp), nbf, Some(now)].into_iter().flatten() {
                    if timestamp.unsigned_abs() >= 1_000 {
                        assert!(
                            !formatted.contains(&timestamp.to_string()),
                            "case `{case}` leaked timestamp into diagnostics: {formatted}"
                        );
                    }
                }
            }
        }
    }

    // Structural errors are still reported by validate_at even when timestamps are fresh.
    let mut bad_structure = direct_page_party_claims();
    bad_structure.iat = NOW;
    bad_structure.exp = NOW + 60;
    bad_structure.tctx.acting_for = None;
    assert_eq!(
        bad_structure.validate_at(NOW),
        Err(CallContextValidationError::MissingRequiredClaim(
            "tctx.actingFor"
        ))
    );
}

#[test]
fn unsupported_acting_for_guard_allows_absent_and_unrelated_headers() {
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};

    use super::refuse_unsupported_acting_for;

    let empty = HeaderMap::new();
    assert_eq!(refuse_unsupported_acting_for(&empty), Ok(()));

    let mut unrelated = HeaderMap::new();
    unrelated.insert(AUTHORIZATION, HeaderValue::from_static("Bearer synthetic"));
    unrelated.insert(
        HeaderName::from_static("txn-token"),
        HeaderValue::from_static("synthetic-txn-token"),
    );
    unrelated.insert(
        HeaderName::from_static("registry-acting-for-other"),
        HeaderValue::from_static(SYNTHETIC_PARTY),
    );
    unrelated.insert(
        HeaderName::from_static("x-registry-acting-for"),
        HeaderValue::from_static(SYNTHETIC_PARTY),
    );
    assert_eq!(refuse_unsupported_acting_for(&unrelated), Ok(()));
}

#[test]
fn unsupported_acting_for_guard_refuses_party_headers_in_every_shape() {
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use registry_platform_authcommon::{FailedCheck, RefusalClass};

    use super::{
        refuse_unsupported_acting_for, ActingForUnsupported, ACTING_FOR_ACTOR_HEADER,
        ACTING_FOR_HEADER, ACTING_FOR_UNSUPPORTED_CODE,
    };

    assert_eq!(ACTING_FOR_HEADER, "registry-acting-for");
    assert_eq!(ACTING_FOR_ACTOR_HEADER, "registry-acting-for-actor");
    assert_eq!(ACTING_FOR_UNSUPPORTED_CODE, "acting-for.unsupported");

    const CANARY_PARTY: &str = "canary-party-value-7f3a";
    const CANARY_ACTOR: &str = "canary-actor-value-9b2c";

    type RawHeader<'a> = (&'a str, &'a [u8]);

    let cases: &[(&str, &[RawHeader<'_>])] = &[
        (
            "acting-for valid uuid",
            &[("Registry-Acting-For", SYNTHETIC_PARTY.as_bytes())],
        ),
        (
            "acting-for arbitrary text",
            &[("registry-acting-for", CANARY_PARTY.as_bytes())],
        ),
        ("acting-for empty", &[("Registry-Acting-For", b"")]),
        (
            "acting-for non-utf8 bytes",
            &[("Registry-Acting-For", b"\x80\x81canary-party-value-7f3a")],
        ),
        (
            "acting-for mixed case",
            &[("ReGiStRy-AcTiNg-FoR", CANARY_PARTY.as_bytes())],
        ),
        (
            "acting-for duplicate",
            &[
                ("Registry-Acting-For", SYNTHETIC_PARTY.as_bytes()),
                ("Registry-Acting-For", CANARY_PARTY.as_bytes()),
            ],
        ),
        (
            "acting-for-actor alone",
            &[("Registry-Acting-For-Actor", CANARY_ACTOR.as_bytes())],
        ),
        (
            "acting-for-actor empty",
            &[("Registry-Acting-For-Actor", b"")],
        ),
        (
            "acting-for-actor non-utf8 bytes",
            &[(
                "Registry-Acting-For-Actor",
                b"\x80\x81canary-actor-value-9b2c",
            )],
        ),
        (
            "acting-for-actor mixed case",
            &[("REGISTRY-ACTING-FOR-ACTOR", CANARY_ACTOR.as_bytes())],
        ),
        (
            "acting-for-actor duplicate",
            &[
                ("Registry-Acting-For-Actor", b"actor-1"),
                ("Registry-Acting-For-Actor", CANARY_ACTOR.as_bytes()),
            ],
        ),
        (
            "both headers present",
            &[
                ("Registry-Acting-For", CANARY_PARTY.as_bytes()),
                ("Registry-Acting-For-Actor", CANARY_ACTOR.as_bytes()),
            ],
        ),
    ];

    for &(case, entries) in cases {
        let mut headers = HeaderMap::new();
        for &(name, value) in entries {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
                HeaderValue::from_bytes(value).expect("valid header value"),
            );
        }
        let error = refuse_unsupported_acting_for(&headers)
            .expect_err("acting-for header must be refused on unsupported route");
        assert_eq!(error, ActingForUnsupported, "case `{case}`");
        assert_eq!(error.code(), "acting-for.unsupported", "case `{case}`");
        assert_eq!(error.http_status(), 403, "case `{case}`");
        assert_eq!(
            error.failed_check(),
            FailedCheck::Operation,
            "case `{case}`"
        );
        assert_eq!(
            error.failed_check().class(),
            RefusalClass::Admission,
            "case `{case}`"
        );
        let formatted = format!("{error} {error:?}");
        assert!(
            !formatted.contains(CANARY_PARTY)
                && !formatted.contains(CANARY_ACTOR)
                && !formatted.contains(SYNTHETIC_PARTY),
            "case `{case}` leaked header value into diagnostics"
        );
    }
}
