// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{jwk::JwkSet, Algorithm};
use registry_platform_crypto::jws::sign_compact_jws;
use registry_platform_crypto::{
    generate_private_jwk, GeneratedKeyAlgorithm, KeyReadiness, LocalJwkSigner, PrivateJwk,
    PublicJwk, SigningAlgorithm, SigningError, SigningProvider,
};
use serde_json::{json, Map, Value};

use super::{
    CallContextCall, CallContextDetails, CallContextFunction, CallContextPerson,
    CallContextService, CallContextSigner, CallContextSignerConfigError, CallContextSigningError,
    CallContextSigningInput,
};
use crate::call_context::tests::{
    INVALID_DECLARATION_DIGESTS, SYNTHETIC_BARE_DIGEST, SYNTHETIC_DIGEST,
};
use crate::call_context::verification::{CALL_CONTEXT_JWS_LIMITS, MAX_CALL_CONTEXT_KID_BYTES};
use crate::call_context::{
    access_token_hash, ActingForContext, CallContextCallerKind, CallContextValidationError,
    CallContextVerificationError, CallContextVerifier, CallVia, RunCorrelation, ScheduleContext,
    VerifiedCallContext, WebhookContext, WebhookDelivery, CALL_CONTEXT_TOKEN_TYPE,
    MAX_CALL_CONTEXT_LIFETIME_SECS,
};
use crate::{JwksFetcher, JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig};

const TRUST_DOMAIN: &str = "https://service.example";
const PRODUCT_AUDIENCE: &str = "https://breg.example/api";
const OTHER_AUDIENCE: &str = "https://other.example/api";
const SIGN_IN_ISSUER: &str = "https://canary-issuer.example";
const SYNTHETIC_TXN: &str = "call-0123456789abcdef";
const SYNTHETIC_PERSON_SUB: &str = "canary-person-subject-01";
const SYNTHETIC_CLIENT_SUB: &str = "canary-machine-client-01";
const SYNTHETIC_INLINE_WEBHOOK_SUB: &str =
    "urn:registry:service:permits-portal:function:intake-hook";
const SYNTHETIC_PARTY: &str = "00000000-0000-4000-8000-000000000001";
const SYNTHETIC_OCCURRENCE: &str = "2026-12-14T09:00:00Z";
const SYNTHETIC_BEARER: &str = "canary.synthetic.bearer-token-value";
const IAT: i64 = 1_765_700_000;
const EXP: i64 = 1_765_700_060;
const NOW: i64 = 1_765_700_030;

fn generate_es256_key(kid: &str) -> PrivateJwk {
    let mut key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("generate ES256 key");
    key.kid = Some(kid.to_owned());
    key
}

fn jwks_bytes(keys: &[PublicJwk]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": keys })).expect("serialize JWKS")
}

fn build_verifier_from_signers(signers: &[&CallContextSigner]) -> CallContextVerifier {
    let publics: Vec<PublicJwk> = signers
        .iter()
        .map(|signer| signer.public_jwk().clone())
        .collect();
    CallContextVerifier::from_jwks_bytes(TRUST_DOMAIN, &jwks_bytes(&publics))
        .expect("build verifier from signer public keys")
}

fn decode_compact_parts(token: &str) -> (Value, Value, Vec<u8>) {
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3, "compact JWS must have three segments");
    let header_bytes = URL_SAFE_NO_PAD
        .decode(segments[0])
        .expect("decode protected header");
    let payload_bytes = URL_SAFE_NO_PAD.decode(segments[1]).expect("decode payload");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(segments[2])
        .expect("decode signature");
    let header = serde_json::from_slice(&header_bytes).expect("parse header JSON");
    let payload = serde_json::from_slice(&payload_bytes).expect("parse payload JSON");
    (header, payload, sig_bytes)
}

fn person_caller() -> CallContextPerson {
    CallContextPerson {
        sign_in_issuer: SIGN_IN_ISSUER.to_owned(),
        subject: SYNTHETIC_PERSON_SUB.to_owned(),
        sign_in: "citizen".to_owned(),
    }
}

fn function_meta(name: &str) -> CallContextFunction {
    CallContextFunction {
        function: name.to_owned(),
        service: "permits-portal".to_owned(),
        declaration_digest: SYNTHETIC_DIGEST.to_owned(),
    }
}

fn acting_for() -> ActingForContext {
    ActingForContext {
        register: PRODUCT_AUDIENCE.to_owned(),
        party: SYNTHETIC_PARTY.to_owned(),
    }
}

fn run_correlation() -> RunCorrelation {
    RunCorrelation {
        id: "run-synthetic-01".to_owned(),
        step: "verify_record".to_owned(),
        attempt: 2,
    }
}

fn signing_input(audience: &str, call: CallContextCall) -> CallContextSigningInput {
    CallContextSigningInput {
        call_id: SYNTHETIC_TXN.to_owned(),
        audience: audience.to_owned(),
        call,
    }
}

fn direct_page_party_input() -> CallContextSigningInput {
    signing_input(
        PRODUCT_AUDIENCE,
        CallContextCall::DirectPageParty {
            person: person_caller(),
            acting_for: acting_for(),
        },
    )
}

fn person_function_input(
    function: &str,
    audience: &str,
    service_role: Option<&str>,
    party: Option<ActingForContext>,
) -> CallContextSigningInput {
    signing_input(
        audience,
        CallContextCall::PersonFunction {
            person: person_caller(),
            function: function_meta(function),
            service_role: service_role.map(ToOwned::to_owned),
            acting_for: party,
        },
    )
}

fn service_input(
    service: CallContextService,
    function: &str,
    service_role: Option<&str>,
) -> CallContextSigningInput {
    signing_input(
        PRODUCT_AUDIENCE,
        CallContextCall::ServiceFunction {
            service,
            function: function_meta(function),
            service_role: service_role.map(ToOwned::to_owned),
        },
    )
}

fn machine_input(caller_role: Option<&str>, service_role: Option<&str>) -> CallContextSigningInput {
    service_input(
        CallContextService::Machine {
            client: SYNTHETIC_CLIENT_SUB.to_owned(),
            caller_role: caller_role.map(ToOwned::to_owned),
        },
        "sync-records",
        service_role,
    )
}

fn schedule_input(occurrence: Option<&str>) -> CallContextSigningInput {
    service_input(
        CallContextService::Schedule {
            client: SYNTHETIC_CLIENT_SUB.to_owned(),
            caller_role: Some("scheduler-runner".to_owned()),
            run: RunCorrelation {
                id: "run-schedule-01".to_owned(),
                step: "sweep".to_owned(),
                attempt: 1,
            },
            schedule: occurrence.map(|value| ScheduleContext {
                occurrence: value.to_owned(),
            }),
        },
        "nightly-sweep",
        None,
    )
}

fn queued_webhook_input() -> CallContextSigningInput {
    service_input(
        CallContextService::QueuedWebhook {
            client: SYNTHETIC_CLIENT_SUB.to_owned(),
            caller_role: Some("webhook-runner".to_owned()),
            run: RunCorrelation {
                id: "run-webhook-01".to_owned(),
                step: "dispatch".to_owned(),
                attempt: 1,
            },
            event_id: "evt-synthetic-01".to_owned(),
        },
        "process-event",
        None,
    )
}

fn inline_webhook_input() -> CallContextSigningInput {
    service_input(
        CallContextService::InlineWebhook {
            subject: SYNTHETIC_INLINE_WEBHOOK_SUB.to_owned(),
            event_id: "evt-synthetic-02".to_owned(),
        },
        "intake-hook",
        Some("intake-writer"),
    )
}

fn assert_value_free_error(
    case: &str,
    err: &(impl std::fmt::Display + std::fmt::Debug),
    forbidden: &[&str],
) {
    let text = format!("{err} {err:?}");
    for needle in forbidden {
        if !needle.is_empty() {
            assert!(
                !text.contains(needle),
                "case `{case}` leaked sensitive value into error diagnostics"
            );
        }
    }
}

/// Configurable in-memory `SigningProvider` test double for exercising
/// readiness, metadata drift, failure, call-count, and oversized-signature
/// boundaries without external dependencies.
struct StubSigningProvider {
    inner: LocalJwkSigner,
    algorithm: Mutex<SigningAlgorithm>,
    key_id: String,
    drifted_key_id: String,
    use_drifted_key_id: AtomicBool,
    public_jwk: PublicJwk,
    readiness: Mutex<KeyReadiness>,
    fail_sign: bool,
    override_signature_len: Option<usize>,
    sign_calls: AtomicUsize,
}

impl StubSigningProvider {
    fn from_key(key: PrivateJwk) -> Self {
        let local = LocalJwkSigner::new(key).expect("local signer");
        let algorithm = local.algorithm();
        let key_id = local.key_id().to_owned();
        let public_jwk = local.public_jwk();
        Self {
            inner: local,
            algorithm: Mutex::new(algorithm),
            key_id,
            drifted_key_id: "ctx-drifted-kid".to_owned(),
            use_drifted_key_id: AtomicBool::new(false),
            public_jwk,
            readiness: Mutex::new(KeyReadiness::Ready),
            fail_sign: false,
            override_signature_len: None,
            sign_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.sign_calls.load(Ordering::SeqCst)
    }
}

impl SigningProvider for StubSigningProvider {
    fn algorithm(&self) -> SigningAlgorithm {
        *self.algorithm.lock().expect("lock algorithm")
    }

    fn key_id(&self) -> &str {
        if self.use_drifted_key_id.load(Ordering::SeqCst) {
            &self.drifted_key_id
        } else {
            &self.key_id
        }
    }

    fn public_jwk(&self) -> PublicJwk {
        self.public_jwk.clone()
    }

    fn readiness(&self) -> KeyReadiness {
        *self.readiness.lock().expect("lock readiness")
    }

    fn sign<'life0, 'life1, 'async_trait>(
        &'life0 self,
        payload: &'life1 [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, SigningError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.sign_calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail_sign;
        let override_len = self.override_signature_len;
        let inner = self.inner.clone();
        let owned_payload = payload.to_vec();
        Box::pin(async move {
            if fail {
                return Err(SigningError::external("synthetic provider failure"));
            }
            if let Some(len) = override_len {
                return Ok(vec![0x5a; len]);
            }
            inner.sign(&owned_payload).await
        })
    }
}

#[tokio::test]
async fn a_direct_page_call_without_a_party_is_signed_as_the_person_alone() {
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-k1"))
        .expect("signer");
    let input = signing_input(
        OTHER_AUDIENCE,
        CallContextCall::DirectPage {
            person: person_caller(),
        },
    );
    let signed = signer
        .sign_at(&input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("signed");
    let (_, payload, _) = decode_compact_parts(signed.as_str());
    assert_eq!(payload["tctx"], json!({"audience": OTHER_AUDIENCE}));
    assert_eq!(payload["rctx"]["signInIssuer"], SIGN_IN_ISSUER);
    assert_eq!(payload["sub"], SYNTHETIC_PERSON_SUB);
    let verifier = build_verifier_from_signers(&[&signer]);
    assert!(verifier
        .verify_token_at(signed.as_str(), OTHER_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .is_err());
    assert!(verifier
        .clone()
        .accept_direct_page_with_roles()
        .verify_token_at(signed.as_str(), OTHER_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .is_err());
    assert!(verifier
        .accept_direct_page_without_party()
        .verify_token_at(signed.as_str(), OTHER_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .is_ok());
}

#[tokio::test]
async fn round_trips_every_valid_call_shape_through_shared_verifier() {
    let key = generate_es256_key("ctx-sign-k1");
    let signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, key).expect("build call context signer");
    assert_eq!(signer.trust_domain(), TRUST_DOMAIN);
    assert_eq!(signer.key_id(), "ctx-sign-k1");
    assert_eq!(signer.readiness(), KeyReadiness::Ready);

    let verifier = build_verifier_from_signers(&[&signer]);

    type VerifiedCheck = fn(&VerifiedCallContext);
    let cases: Vec<(&str, CallContextSigningInput, VerifiedCheck)> = vec![
        ("direct_page_party", direct_page_party_input(), |verified| {
            assert_eq!(verified.caller_kind(), CallContextCallerKind::Person);
            assert_eq!(verified.via(), CallVia::Page);
            assert!(verified.function.is_none());
            assert!(verified.service_role.is_none());
            assert_eq!(verified.acting_for, Some(acting_for()));
            let person = verified.person().expect("person subject");
            assert_eq!(person.sign_in_issuer, SIGN_IN_ISSUER);
            assert_eq!(person.subject, SYNTHETIC_PERSON_SUB);
            assert_eq!(person.sign_in, "citizen");
        }),
        (
            "person_function_as_caller_without_party",
            person_function_input("submit-form", PRODUCT_AUDIENCE, None, None),
            |verified| {
                assert_eq!(verified.caller_kind(), CallContextCallerKind::Person);
                assert_eq!(verified.via(), CallVia::Page);
                assert!(verified.service_role.is_none());
                assert!(verified.acting_for.is_none());
                let func = verified.function.as_ref().expect("function metadata");
                assert_eq!(func.function, "submit-form");
                assert_eq!(func.service, "permits-portal");
                assert_eq!(func.declaration_digest, SYNTHETIC_DIGEST);
            },
        ),
        (
            "person_function_as_caller_with_party",
            person_function_input("submit-form", PRODUCT_AUDIENCE, None, Some(acting_for())),
            |verified| {
                assert_eq!(verified.caller_kind(), CallContextCallerKind::Person);
                assert!(verified.service_role.is_none());
                assert_eq!(verified.acting_for, Some(acting_for()));
            },
        ),
        (
            "person_function_as_service_toward_another_audience_with_party",
            person_function_input(
                "start-application",
                OTHER_AUDIENCE,
                Some("workflow-starter"),
                Some(acting_for()),
            ),
            |verified| {
                assert_eq!(verified.audience, OTHER_AUDIENCE);
                assert_eq!(verified.service_role.as_deref(), Some("workflow-starter"));
                assert_eq!(verified.acting_for, Some(acting_for()));
                assert_eq!(
                    verified.person().expect("person").subject,
                    SYNTHETIC_PERSON_SUB
                );
            },
        ),
        (
            "machine_with_independent_roles",
            machine_input(Some("batch-sync"), Some("registry-writer")),
            |verified| {
                assert_eq!(verified.caller_kind(), CallContextCallerKind::Service);
                assert_eq!(verified.via(), CallVia::Machine);
                assert_eq!(verified.service_role.as_deref(), Some("registry-writer"));
                assert!(verified.acting_for.is_none());
                let service = verified.service().expect("service subject");
                assert_eq!(service.client, SYNTHETIC_CLIENT_SUB);
                assert_eq!(service.caller_role.as_deref(), Some("batch-sync"));
                assert!(service.run.is_none());
                assert!(service.schedule.is_none());
                assert!(service.webhook.is_none());
            },
        ),
        (
            "machine_without_roles",
            machine_input(None, None),
            |verified| {
                assert_eq!(verified.via(), CallVia::Machine);
                assert!(verified.service_role.is_none());
                assert!(verified.service().expect("service").caller_role.is_none());
            },
        ),
        (
            "scheduled_round_with_occurrence",
            schedule_input(Some(SYNTHETIC_OCCURRENCE)),
            |verified| {
                assert_eq!(verified.via(), CallVia::Schedule);
                let service = verified.service().expect("service subject");
                assert!(service.run.is_some());
                assert_eq!(
                    service.schedule,
                    Some(ScheduleContext {
                        occurrence: SYNTHETIC_OCCURRENCE.to_owned(),
                    })
                );
            },
        ),
        (
            "scheduled_round_without_occurrence",
            schedule_input(None),
            |verified| {
                assert_eq!(verified.via(), CallVia::Schedule);
                let service = verified.service().expect("service subject");
                assert!(service.run.is_some());
                assert!(service.schedule.is_none());
            },
        ),
        ("queued_webhook", queued_webhook_input(), |verified| {
            assert_eq!(verified.via(), CallVia::Webhook);
            let service = verified.service().expect("service subject");
            assert!(service.run.is_some());
            assert_eq!(
                service.webhook,
                Some(WebhookContext {
                    event_id: "evt-synthetic-01".to_owned(),
                    delivery: WebhookDelivery::Queued,
                })
            );
        }),
        ("inline_webhook", inline_webhook_input(), |verified| {
            assert_eq!(verified.via(), CallVia::Webhook);
            assert_eq!(verified.service_role.as_deref(), Some("intake-writer"));
            let service = verified.service().expect("service subject");
            assert_eq!(service.client, SYNTHETIC_INLINE_WEBHOOK_SUB);
            assert!(service.run.is_none());
            assert!(service.caller_role.is_none());
            assert_eq!(
                service.webhook,
                Some(WebhookContext {
                    event_id: "evt-synthetic-02".to_owned(),
                    delivery: WebhookDelivery::Inline,
                })
            );
        }),
    ];

    for (case, input, assert_verified) in cases {
        let signed = signer
            .sign_at(&input, SYNTHETIC_BEARER, IAT, EXP)
            .await
            .unwrap_or_else(|err| panic!("case `{case}` must sign, got {err:?}"));
        assert_eq!(signed.issued_at(), IAT, "case `{case}` iat");
        assert_eq!(signed.expires_at(), EXP, "case `{case}` exp");
        assert_eq!(signed.key_id(), "ctx-sign-k1", "case `{case}` kid");

        let (header, payload, sig) = decode_compact_parts(signed.as_str());
        assert_eq!(
            header,
            json!({
                "alg": "ES256",
                "typ": CALL_CONTEXT_TOKEN_TYPE,
                "kid": "ctx-sign-k1",
            }),
            "case `{case}` protected header"
        );
        let header_keys: BTreeSet<&str> = header
            .as_object()
            .expect("header object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            header_keys,
            ["alg", "kid", "typ"].into_iter().collect(),
            "case `{case}` exact header keys"
        );
        assert_eq!(sig.len(), 64, "case `{case}` ES256 fixed-width signature");

        let payload_obj = payload.as_object().expect("payload object");
        assert!(
            !payload_obj.contains_key("iss"),
            "case `{case}` must never emit iss"
        );
        assert!(
            !payload_obj.contains_key("nbf"),
            "case `{case}` must never emit nbf"
        );
        assert_eq!(
            payload_obj.get("ath").and_then(Value::as_str),
            Some(access_token_hash(SYNTHETIC_BEARER).as_str()),
            "case `{case}` ath must match sha256(bearer)"
        );

        let verified = verifier
            .verify_token_at(signed.as_str(), &input.audience, SYNTHETIC_BEARER, NOW)
            .unwrap_or_else(|err| panic!("case `{case}` must verify, got {err:?}"));
        assert_eq!(verified.call_id, input.call_id, "case `{case}` call_id");
        assert_eq!(verified.trust_domain, TRUST_DOMAIN, "case `{case}` aud");
        assert_eq!(verified.audience, input.audience, "case `{case}` audience");
        assert_eq!(verified.issued_at, IAT, "case `{case}` verified iat");
        assert_eq!(verified.expires_at, EXP, "case `{case}` verified exp");
        if let Some(func) = verified.function.as_ref() {
            assert_eq!(
                payload_obj["tctx"]["declarationDigest"].as_str(),
                Some(SYNTHETIC_DIGEST),
                "case `{case}` signed declarationDigest must keep canonical sha256: form"
            );
            assert_eq!(
                func.declaration_digest, SYNTHETIC_DIGEST,
                "case `{case}` verified declarationDigest must keep canonical sha256: form"
            );
        }
        assert_verified(&verified);

        let token_owned = signed.into_token();
        assert!(token_owned.split('.').count() == 3);
    }
}

#[tokio::test]
async fn signed_txn_token_is_refused_by_access_token_verifier() {
    let key = generate_es256_key("ctx-never-at-k1");
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, key).expect("build signer");
    let signed = signer
        .sign(
            &direct_page_party_input(),
            SYNTHETIC_BEARER,
            MAX_CALL_CONTEXT_LIFETIME_SECS,
        )
        .await
        .expect("sign call context");

    let jwks: JwkSet = serde_json::from_slice(&jwks_bytes(&[signer.public_jwk().clone()]))
        .expect("parse public JWKS into JwkSet");
    let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
    let cfg = TokenVerifierConfig::access_token_profile(
        TRUST_DOMAIN,
        vec![TRUST_DOMAIN.to_owned()],
        vec![Algorithm::ES256],
        vec!["at+jwt".to_owned(), "JWT".to_owned()],
    );
    let access_verifier = TokenVerifier::new(cfg, fetcher);

    let err = access_verifier
        .verify(signed.as_str())
        .await
        .expect_err("access-token verifier must refuse signed Txn-Token");
    assert!(
        matches!(err, OidcError::TokenTypeNotAllowed),
        "expected TokenTypeNotAllowed, got {err:?}"
    );
}

#[tokio::test]
async fn supports_key_rotation_overlap_and_retirement_with_verifier() {
    let old_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-rot-1"))
            .expect("old signer");
    let new_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-rot-2"))
            .expect("new signer");

    let old_token = old_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign with old key");
    let new_token = new_signer
        .sign_at(&schedule_input(None), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign with new key");

    let overlap_verifier = build_verifier_from_signers(&[&old_signer, &new_signer]);
    overlap_verifier
        .verify_token_at(old_token.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("old key verifies during overlap");
    overlap_verifier
        .verify_token_at(new_token.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("new key verifies during overlap");

    let rotated_verifier = build_verifier_from_signers(&[&new_signer]);
    assert_eq!(
        rotated_verifier.verify_token_at(
            old_token.as_str(),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW
        ),
        Err(CallContextVerificationError::UnknownKeyId)
    );
    rotated_verifier
        .verify_token_at(new_token.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("new key still verifies after retirement");
}

#[tokio::test]
async fn signing_is_separate_from_bearer_parsing_and_authority() {
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-k1"))
        .expect("build signer");
    let verifier = build_verifier_from_signers(&[&signer]);

    // 1. Opaque non-JWT bearer is hashed verbatim without JWT parsing.
    let opaque_bearer = "opaque-synthetic-bearer-01";
    let opaque_signed = signer
        .sign_at(&direct_page_party_input(), opaque_bearer, IAT, EXP)
        .await
        .expect("opaque bearer signs");
    verifier
        .verify_token_at(opaque_signed.as_str(), PRODUCT_AUDIENCE, opaque_bearer, NOW)
        .expect("opaque bearer round-trips");
    assert_eq!(
        verifier.verify_token_at(
            opaque_signed.as_str(),
            PRODUCT_AUDIENCE,
            "opaque-synthetic-bearer-02",
            NOW
        ),
        Err(CallContextVerificationError::AccessTokenHashMismatch)
    );

    // 2. Expired synthetic JWT with a different service subject still signs
    // because CallContextSigner never validates bearer claims or authority.
    let mismatched_expired_bearer = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"at+jwt","kid":"idp-k1"}"#),
        URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://idp.example","sub":"service-account-different","aud":"https://other.example","exp":1}"#
        ),
        URL_SAFE_NO_PAD.encode(b"synthetic-invalid-signature")
    );
    let input = person_function_input("submit-form", PRODUCT_AUDIENCE, Some("lookup"), None);
    let signed = signer
        .sign_at(&input, &mismatched_expired_bearer, IAT, EXP)
        .await
        .expect("signer ignores bearer claims and expiry");
    let verified = verifier
        .verify_token_at(
            signed.as_str(),
            PRODUCT_AUDIENCE,
            &mismatched_expired_bearer,
            NOW,
        )
        .expect("mismatched service bearer still verifies by ath");
    assert_eq!(
        verified.person().expect("person").subject,
        SYNTHETIC_PERSON_SUB
    );
}

#[tokio::test]
async fn enforces_exact_clock_and_lifetime_rules() {
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-k1"))
        .expect("build signer");
    let verifier = build_verifier_from_signers(&[&signer]);
    let input = direct_page_party_input();

    // Exact boundary lifetimes (1s and 60s) succeed and verify.
    for lifetime in [1, MAX_CALL_CONTEXT_LIFETIME_SECS] {
        let signed = signer
            .sign_at(&input, SYNTHETIC_BEARER, IAT, IAT + lifetime)
            .await
            .unwrap_or_else(|err| panic!("lifetime {lifetime}s must sign, got {err:?}"));
        verifier
            .verify_token_at(signed.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, IAT)
            .unwrap_or_else(|err| panic!("lifetime {lifetime}s must verify, got {err:?}"));
    }

    // Wall-clock sign helper accepts 1s and 60s and verifies against wall clock.
    for lifetime in [1, MAX_CALL_CONTEXT_LIFETIME_SECS] {
        let signed = signer
            .sign(&input, SYNTHETIC_BEARER, lifetime)
            .await
            .unwrap_or_else(|err| panic!("wall-clock lifetime {lifetime}s must sign, got {err:?}"));
        assert_eq!(signed.expires_at() - signed.issued_at(), lifetime);
        verifier
            .verify_token(signed.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER)
            .unwrap_or_else(|err| {
                panic!("wall-clock lifetime {lifetime}s must verify, got {err:?}")
            });
    }

    // Strict lifetime refusals (no leeway) on sign_at, including overflow cases.
    let invalid_at_cases = [
        (
            "zero_lifetime",
            IAT,
            IAT,
            CallContextValidationError::NonPositiveLifetime,
        ),
        (
            "negative_lifetime",
            IAT,
            IAT - 1,
            CallContextValidationError::NonPositiveLifetime,
        ),
        (
            "lifetime_61_seconds",
            IAT,
            IAT + MAX_CALL_CONTEXT_LIFETIME_SECS + 1,
            CallContextValidationError::LifetimeExceedsMaximum,
        ),
        (
            "positive_overflow",
            i64::MIN,
            i64::MAX,
            CallContextValidationError::LifetimeExceedsMaximum,
        ),
        (
            "negative_overflow",
            i64::MAX,
            i64::MIN,
            CallContextValidationError::NonPositiveLifetime,
        ),
    ];
    for (case, iat, exp, expected_val) in invalid_at_cases {
        let err = signer
            .sign_at(&input, SYNTHETIC_BEARER, iat, exp)
            .await
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(
            err,
            CallContextSigningError::InvalidClaims(expected_val),
            "case `{case}` error"
        );
        assert_eq!(err.reason(), expected_val.reason(), "case `{case}` reason");
    }

    // Strict lifetime refusals on wall-clock sign helper.
    for (case, lifetime, expected_val) in [
        (
            "wall_zero",
            0,
            CallContextValidationError::NonPositiveLifetime,
        ),
        (
            "wall_negative",
            -5,
            CallContextValidationError::NonPositiveLifetime,
        ),
        (
            "wall_min",
            i64::MIN,
            CallContextValidationError::NonPositiveLifetime,
        ),
        (
            "wall_61",
            MAX_CALL_CONTEXT_LIFETIME_SECS + 1,
            CallContextValidationError::LifetimeExceedsMaximum,
        ),
        (
            "wall_max",
            i64::MAX,
            CallContextValidationError::LifetimeExceedsMaximum,
        ),
    ] {
        let err = signer
            .sign(&input, SYNTHETIC_BEARER, lifetime)
            .await
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(
            err,
            CallContextSigningError::InvalidClaims(expected_val),
            "case `{case}` error"
        );
    }
}

#[tokio::test]
async fn signer_configuration_validates_trust_domain_algorithm_kid_and_key_material() {
    let valid_key = generate_es256_key("ctx-k1");
    let secret_d = valid_key.d.clone().expect("private d");

    // Invalid trust domain.
    for bad_domain in [
        "",
        "   ",
        " https://service.example",
        "https://service.example ",
        "https://service.example\ncanary-domain",
    ] {
        let err = CallContextSigner::from_private_jwk(bad_domain, valid_key.clone())
            .expect_err("invalid trust domain must fail");
        assert_eq!(err, CallContextSignerConfigError::InvalidTrustDomain);
        assert_value_free_error("bad_domain", &err, &["canary-domain", &secret_d]);
    }

    // Unsupported algorithms (EdDSA, ES384, RS256, HS256, alg: None).
    let mut ed25519 =
        generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("generate Ed25519");
    ed25519.kid = Some("ctx-ed".to_owned());
    let mut es384 = generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("generate ES384");
    es384.kid = Some("ctx-es384".to_owned());
    let mut rs384 = generate_private_jwk(GeneratedKeyAlgorithm::Rs384).expect("generate RS384");
    rs384.kid = Some("ctx-rs384".to_owned());
    let mut rs256 = rs384.clone();
    rs256.alg = Some("RS256".to_owned());
    let mut hs256 = valid_key.clone();
    hs256.alg = Some("HS256".to_owned());
    let mut missing_alg = valid_key.clone();
    missing_alg.alg = None;

    for (case, bad_key) in [
        ("ed25519", ed25519.clone()),
        ("es384", es384),
        ("rs384", rs384),
        ("rs256", rs256),
        ("hs256", hs256),
        ("missing_alg", missing_alg),
    ] {
        let err = CallContextSigner::from_private_jwk(TRUST_DOMAIN, bad_key)
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(
            err,
            CallContextSignerConfigError::UnsupportedAlgorithm,
            "case `{case}`"
        );
    }

    // Provider wrapping non-ES256 algorithm refused via CallContextSigner::new.
    let ed_provider = Arc::new(LocalJwkSigner::new(ed25519).expect("ed local signer"));
    assert_eq!(
        CallContextSigner::new(TRUST_DOMAIN, ed_provider).unwrap_err(),
        CallContextSignerConfigError::UnsupportedAlgorithm
    );

    // Invalid kid values (missing, empty, blank, control char, 1025 bytes).
    let oversized_kid = "k".repeat(MAX_CALL_CONTEXT_KID_BYTES + 1);
    for (case, bad_kid) in [
        ("missing_kid", None),
        ("empty_kid", Some(String::new())),
        ("blank_kid", Some("   ".to_owned())),
        ("control_char_kid", Some("canary\nkid".to_owned())),
        ("oversized_kid", Some(oversized_kid)),
    ] {
        let mut key = valid_key.clone();
        key.kid = bad_kid;
        let err = CallContextSigner::from_private_jwk(TRUST_DOMAIN, key)
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(
            err,
            CallContextSignerConfigError::InvalidKeyId,
            "case `{case}`"
        );
        assert_value_free_error(case, &err, &["canary", &secret_d]);
    }

    // Exact maximum kid length (1024 bytes) succeeds and round-trips through verifier.
    let max_kid = "k".repeat(MAX_CALL_CONTEXT_KID_BYTES);
    let max_kid_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key(&max_kid))
            .expect("1024-byte kid is valid");
    let max_kid_verifier = build_verifier_from_signers(&[&max_kid_signer]);
    let max_kid_token = max_kid_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign with 1024-byte kid");
    max_kid_verifier
        .verify_token_at(
            max_kid_token.as_str(),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("1024-byte kid round-trips through verifier");

    // Provider key_id mismatch against public_jwk.kid.
    let mut mismatch_provider = StubSigningProvider::from_key(valid_key.clone());
    mismatch_provider.public_jwk.kid = Some("ctx-different-kid".to_owned());
    assert_eq!(
        CallContextSigner::new(TRUST_DOMAIN, Arc::new(mismatch_provider)).unwrap_err(),
        CallContextSignerConfigError::KeyIdMismatch
    );

    // Invalid off-curve P-256 public point.
    let mut off_curve_key = valid_key.clone();
    off_curve_key.x = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned());
    off_curve_key.y = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned());
    let err = CallContextSigner::from_private_jwk(TRUST_DOMAIN, off_curve_key)
        .expect_err("off-curve public point must fail");
    assert_eq!(err, CallContextSignerConfigError::InvalidPublicKey);
    assert_value_free_error("off_curve", &err, &[&secret_d]);

    // Truncated private scalar fails as InvalidSigningKey.
    let mut bad_private_key = valid_key.clone();
    bad_private_key.d = Some(URL_SAFE_NO_PAD.encode([1u8; 16]));
    let err = CallContextSigner::from_private_jwk(TRUST_DOMAIN, bad_private_key)
        .expect_err("truncated private scalar must fail");
    assert_eq!(err, CallContextSignerConfigError::InvalidSigningKey);
    assert_value_free_error("truncated_d", &err, &[&secret_d]);

    // Unsignable P-256 scalar of zero parses into LocalJwkSigner, then fails cleanly at sign time.
    let mut zero_scalar_key = valid_key;
    zero_scalar_key.d = Some(URL_SAFE_NO_PAD.encode([0u8; 32]));
    let zero_signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, zero_scalar_key)
        .expect("syntactically valid JWK builds signer");
    let err = zero_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("zero scalar cannot sign");
    assert_eq!(err, CallContextSigningError::SigningFailed);
    assert_eq!(err.reason(), "signing-failed");
}

#[tokio::test]
async fn refuses_unready_drifted_or_failing_signing_providers() {
    let key = generate_es256_key("ctx-provider-k1");
    let provider = Arc::new(StubSigningProvider::from_key(key.clone()));
    let signer = CallContextSigner::new(TRUST_DOMAIN, provider.clone()).expect("build signer");

    // Non-ready states refuse before calling sign().
    for readiness in [
        KeyReadiness::NotReady,
        KeyReadiness::Degraded,
        KeyReadiness::Unknown,
    ] {
        *provider.readiness.lock().expect("lock") = readiness;
        assert_eq!(signer.readiness(), readiness);
        let err = signer
            .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
            .await
            .expect_err("non-ready provider must fail closed");
        assert_eq!(err, CallContextSigningError::SignerNotReady);
        assert_eq!(err.reason(), "signer-not-ready");
        assert_eq!(provider.calls(), 0, "must not invoke sign when not ready");
    }

    // Algorithm drift and key-id drift after construction fail closed before calling sign().
    *provider.readiness.lock().expect("lock") = KeyReadiness::Ready;
    *provider.algorithm.lock().expect("lock") = SigningAlgorithm::EdDsa;
    let err = signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("drifted algorithm must fail closed");
    assert_eq!(err, CallContextSigningError::SignerMetadataMismatch);
    assert_eq!(err.reason(), "signer-metadata-mismatch");
    assert_eq!(
        provider.calls(),
        0,
        "must not invoke sign on metadata drift"
    );

    *provider.algorithm.lock().expect("lock") = SigningAlgorithm::Es256;
    provider.use_drifted_key_id.store(true, Ordering::SeqCst);
    let err = signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("drifted key_id must fail closed");
    assert_eq!(err, CallContextSigningError::SignerMetadataMismatch);
    assert_eq!(err.reason(), "signer-metadata-mismatch");
    assert_eq!(provider.calls(), 0, "must not invoke sign on key_id drift");

    // Underlying provider signing failure maps to value-free SigningFailed.
    let mut failing = StubSigningProvider::from_key(key);
    failing.fail_sign = true;
    let failing_signer =
        CallContextSigner::new(TRUST_DOMAIN, Arc::new(failing)).expect("build failing signer");
    let err = failing_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("failing provider must return SigningFailed");
    assert_eq!(err, CallContextSigningError::SigningFailed);
    assert_eq!(err.reason(), "signing-failed");
    assert_value_free_error(
        "failing_provider",
        &err,
        &[
            "synthetic provider failure",
            SYNTHETIC_BEARER,
            SYNTHETIC_PERSON_SUB,
        ],
    );
}

#[tokio::test]
async fn refuses_malformed_bearers_and_invalid_claim_inputs_without_leaking_values() {
    let provider = Arc::new(StubSigningProvider::from_key(generate_es256_key("ctx-k1")));
    let signer = CallContextSigner::new(TRUST_DOMAIN, provider.clone()).expect("build signer");

    // Malformed bearers refused before invoking provider.
    for (case, bad_bearer) in [
        ("empty_bearer", ""),
        ("blank_bearer", "   "),
        (
            "bearer_prefix",
            "Bearer canary.synthetic.bearer-token-value",
        ),
        ("space_in_bearer", "canary bearer"),
        ("newline_in_bearer", "canary\nbearer"),
        ("nul_in_bearer", "canary\0bearer"),
    ] {
        let err = signer
            .sign_at(&direct_page_party_input(), bad_bearer, IAT, EXP)
            .await
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(err, CallContextSigningError::InvalidBearer, "case `{case}`");
        assert_eq!(err.reason(), "invalid-bearer", "case `{case}`");
        assert_value_free_error(case, &err, &[bad_bearer, "canary"]);
    }

    // Invalid fields across all call shapes.
    let direct_with = |mutate: fn(&mut CallContextSigningInput)| {
        let mut input = direct_page_party_input();
        mutate(&mut input);
        input
    };
    let direct_person = |mutate: fn(&mut CallContextPerson)| {
        let mut person = person_caller();
        mutate(&mut person);
        signing_input(
            PRODUCT_AUDIENCE,
            CallContextCall::DirectPageParty {
                person,
                acting_for: acting_for(),
            },
        )
    };
    let direct_party = |register: &str, party: &str| {
        signing_input(
            PRODUCT_AUDIENCE,
            CallContextCall::DirectPageParty {
                person: person_caller(),
                acting_for: ActingForContext {
                    register: register.to_owned(),
                    party: party.to_owned(),
                },
            },
        )
    };
    let person_fn_input = |function: CallContextFunction| {
        signing_input(
            PRODUCT_AUDIENCE,
            CallContextCall::PersonFunction {
                person: person_caller(),
                function,
                service_role: None,
                acting_for: None,
            },
        )
    };
    let person_fn_with = |mutate: fn(&mut CallContextFunction)| {
        let mut function = function_meta("submit-form");
        mutate(&mut function);
        person_fn_input(function)
    };

    let cases: [(&str, CallContextSigningInput, &str); 22] = [
        (
            "blank_call_id",
            direct_with(|i| i.call_id = "   ".to_owned()),
            "txn",
        ),
        (
            "control_char_audience",
            direct_with(|i| i.audience = "https://canary.example\n/api".to_owned()),
            "tctx.audience",
        ),
        (
            "blank_person_subject",
            direct_person(|p| p.subject = String::new()),
            "sub",
        ),
        (
            "blank_sign_in",
            direct_person(|p| p.sign_in = " \t ".to_owned()),
            "rctx.signIn",
        ),
        (
            "blank_sign_in_issuer",
            direct_person(|p| p.sign_in_issuer = String::new()),
            "rctx.signInIssuer",
        ),
        (
            "uppercase_party_uuid",
            direct_party(PRODUCT_AUDIENCE, "00000000-0000-4000-8000-0000000000AB"),
            "tctx.actingFor.party",
        ),
        (
            "non_hyphenated_party_uuid",
            direct_party(PRODUCT_AUDIENCE, "00000000000040008000000000000001"),
            "tctx.actingFor.party",
        ),
        (
            "braced_party_uuid",
            direct_party(PRODUCT_AUDIENCE, "{00000000-0000-4000-8000-000000000001}"),
            "tctx.actingFor.party",
        ),
        (
            "non_uuid_party",
            direct_party(PRODUCT_AUDIENCE, "canary-not-a-uuid"),
            "tctx.actingFor.party",
        ),
        (
            "blank_acting_for_register",
            direct_party("   ", SYNTHETIC_PARTY),
            "tctx.actingFor.register",
        ),
        (
            "blank_function_name",
            person_fn_with(|f| f.function = "   ".to_owned()),
            "scope",
        ),
        (
            "blank_service_id",
            person_fn_with(|f| f.service = String::new()),
            "req_wl",
        ),
        (
            "control_char_declaration_digest",
            person_fn_with(|f| f.declaration_digest = "sha256:bad\ndigest".to_owned()),
            "tctx.declarationDigest",
        ),
        (
            "blank_service_role",
            person_function_input("submit-form", PRODUCT_AUDIENCE, Some("   "), None),
            "tctx.serviceRole",
        ),
        (
            "blank_caller_role",
            machine_input(Some(""), None),
            "rctx.callerRole",
        ),
        (
            "zero_run_attempt",
            service_input(
                CallContextService::Schedule {
                    schedule: None,
                    client: SYNTHETIC_CLIENT_SUB.to_owned(),
                    caller_role: Some("workflow-runner".to_owned()),
                    run: RunCorrelation {
                        attempt: 0,
                        ..run_correlation()
                    },
                },
                "issue-certificate",
                None,
            ),
            "tctx.run.attempt",
        ),
        (
            "non_utc_offset",
            schedule_input(Some("2026-12-14T09:00:00+02:00")),
            "tctx.schedule.occurrence",
        ),
        (
            "minus_zero_offset",
            schedule_input(Some("2026-12-14T09:00:00-00:00")),
            "tctx.schedule.occurrence",
        ),
        (
            "lowercase_t",
            schedule_input(Some("2026-12-14t09:00:00Z")),
            "tctx.schedule.occurrence",
        ),
        (
            "garbage_occurrence",
            schedule_input(Some("canary-not-a-timestamp")),
            "tctx.schedule.occurrence",
        ),
        (
            "blank_queued_webhook_event_id",
            service_input(
                CallContextService::QueuedWebhook {
                    client: SYNTHETIC_CLIENT_SUB.to_owned(),
                    caller_role: Some("webhook-runner".to_owned()),
                    run: RunCorrelation {
                        id: "run-webhook-01".to_owned(),
                        step: "dispatch".to_owned(),
                        attempt: 1,
                    },
                    event_id: "  ".to_owned(),
                },
                "process-event",
                None,
            ),
            "tctx.webhook.eventId",
        ),
        (
            "blank_inline_webhook_subject",
            service_input(
                CallContextService::InlineWebhook {
                    subject: " ".to_owned(),
                    event_id: "evt-synthetic-02".to_owned(),
                },
                "intake-hook",
                Some("intake-writer"),
            ),
            "sub",
        ),
    ];

    let invalid_digest_cases = INVALID_DECLARATION_DIGESTS
        .iter()
        .map(|&(case, bad_digest)| {
            let mut function = function_meta("submit-form");
            function.declaration_digest = bad_digest.to_owned();
            (
                case,
                person_fn_input(function),
                "tctx.declarationDigest",
                bad_digest,
            )
        });

    for (case, input, field, extra_forbidden) in cases
        .into_iter()
        .map(|(case, input, field)| (case, input, field, ""))
        .chain(invalid_digest_cases)
    {
        let expected = CallContextValidationError::InvalidClaimValue(field);
        let err = signer
            .sign_at(&input, SYNTHETIC_BEARER, IAT, EXP)
            .await
            .expect_err(&format!("case `{case}` must be refused"));
        assert_eq!(
            err,
            CallContextSigningError::InvalidClaims(expected),
            "case `{case}`"
        );
        assert_eq!(err.reason(), expected.reason(), "case `{case}`");
        assert_value_free_error(
            case,
            &err,
            &[
                "canary",
                SYNTHETIC_BEARER,
                SYNTHETIC_PERSON_SUB,
                SYNTHETIC_PARTY,
                SYNTHETIC_CLIENT_SUB,
                SYNTHETIC_BARE_DIGEST,
                "sha512:",
                "SHA256:",
                extra_forbidden.trim(),
            ],
        );
    }

    assert_eq!(
        provider.calls(),
        0,
        "validation failures must not invoke the signing provider"
    );
}

#[tokio::test]
async fn enforces_shared_jws_payload_and_compact_size_bounds() {
    let key = generate_es256_key("ctx-bounds-k1");
    let provider = Arc::new(StubSigningProvider::from_key(key.clone()));
    let signer = CallContextSigner::new(TRUST_DOMAIN, provider.clone()).expect("build signer");
    let verifier = build_verifier_from_signers(&[&signer]);

    // Measure baseline serialized payload size so we can hit exact max_payload_bytes
    // and max_payload_bytes + 1 deterministically.
    let base_input = direct_page_party_input();
    let base_token = signer
        .sign_at(&base_input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("baseline signs");
    let base_payload_b64 = base_token
        .as_str()
        .split('.')
        .nth(1)
        .expect("payload segment");
    let base_payload_len = URL_SAFE_NO_PAD
        .decode(base_payload_b64)
        .expect("decode baseline payload")
        .len();
    let pad_to_exact_max = CALL_CONTEXT_JWS_LIMITS.max_payload_bytes - base_payload_len;

    let mut exact_max_input = direct_page_party_input();
    exact_max_input
        .call_id
        .push_str(&"a".repeat(pad_to_exact_max));
    let exact_token = signer
        .sign_at(&exact_max_input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("payload at exact max_payload_bytes must sign");
    let exact_payload_len = URL_SAFE_NO_PAD
        .decode(exact_token.as_str().split('.').nth(1).expect("payload"))
        .expect("decode exact payload")
        .len();
    assert_eq!(exact_payload_len, CALL_CONTEXT_JWS_LIMITS.max_payload_bytes);
    assert!(exact_token.as_str().len() <= CALL_CONTEXT_JWS_LIMITS.max_compact_bytes);
    verifier
        .verify_token_at(
            exact_token.as_str(),
            PRODUCT_AUDIENCE,
            SYNTHETIC_BEARER,
            NOW,
        )
        .expect("exact max-payload token must verify through shared verifier");

    let calls_before_oversized = provider.calls();
    let mut over_max_input = exact_max_input;
    over_max_input.call_id.push('b');
    let err = signer
        .sign_at(&over_max_input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("payload of max_payload_bytes + 1 must be refused");
    assert_eq!(err, CallContextSigningError::PayloadTooLarge);
    assert_eq!(err.reason(), "payload-too-large");
    assert_eq!(
        provider.calls(),
        calls_before_oversized,
        "oversized payload must be refused before calling signing provider"
    );

    // Oversized signature pushing compact JWS past max_compact_bytes is refused.
    let mut oversized_sig_provider = StubSigningProvider::from_key(key);
    oversized_sig_provider.override_signature_len = Some(CALL_CONTEXT_JWS_LIMITS.max_compact_bytes);
    let oversized_sig_signer =
        CallContextSigner::new(TRUST_DOMAIN, Arc::new(oversized_sig_provider))
            .expect("build signer");
    let err = oversized_sig_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect_err("compact JWS exceeding max_compact_bytes must be refused");
    assert_eq!(err, CallContextSigningError::TokenTooLarge);
    assert_eq!(err.reason(), "token-too-large");
}

#[tokio::test]
async fn debug_formatting_redacts_keys_tokens_and_identities() {
    let key = generate_es256_key("canary-secret-kid");
    let secret_d = key.d.clone().expect("private d");
    let pub_x = key.x.clone().expect("public x");
    let pub_y = key.y.clone().expect("public y");

    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, key).expect("build signer");
    let signer_debug = format!("{signer:?}");
    assert!(signer_debug.contains("CallContextSigner"));
    assert!(signer_debug.contains(TRUST_DOMAIN));
    assert!(!signer_debug.contains(&secret_d));
    assert!(!signer_debug.contains(&pub_x));
    assert!(!signer_debug.contains(&pub_y));
    assert!(!signer_debug.contains("canary-secret-kid"));

    let direct_input = direct_page_party_input();
    let direct_debug = format!("{direct_input:?}");
    assert!(direct_debug.contains("<redacted>"));
    assert!(!direct_debug.contains(SYNTHETIC_PERSON_SUB));
    assert!(!direct_debug.contains(SIGN_IN_ISSUER));
    assert!(!direct_debug.contains(SYNTHETIC_PARTY));

    for (label, input, hidden) in [
        (
            "machine",
            machine_input(Some("batch"), None),
            SYNTHETIC_CLIENT_SUB,
        ),
        (
            "schedule",
            schedule_input(Some(SYNTHETIC_OCCURRENCE)),
            SYNTHETIC_CLIENT_SUB,
        ),
        (
            "queued_webhook",
            queued_webhook_input(),
            SYNTHETIC_CLIENT_SUB,
        ),
        (
            "inline_webhook",
            inline_webhook_input(),
            SYNTHETIC_INLINE_WEBHOOK_SUB,
        ),
    ] {
        let debug = format!("{input:?}");
        assert!(debug.contains("<redacted>"), "{label} must redact identity");
        assert!(!debug.contains(hidden), "{label} leaked identity in Debug");
    }

    let signed = signer
        .sign_at(&direct_input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign");
    let signed_debug = format!("{signed:?}");
    assert!(signed_debug.contains("<redacted>"));
    assert!(!signed_debug.contains(signed.as_str()));
    assert!(!signed_debug.contains("canary-secret-kid"));
    assert!(!signed_debug.contains(SYNTHETIC_BEARER));
    assert!(!signed_debug.contains(SYNTHETIC_PERSON_SUB));
}

#[tokio::test]
async fn signer_refuses_control_char_bearer_while_verifier_accepts_non_whitespace() {
    let key = generate_es256_key("ctx-bearer-compat-k1");
    let local = LocalJwkSigner::new(key.clone()).expect("local signer");
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, key).expect("build signer");
    let verifier = build_verifier_from_signers(&[&signer]);

    // Non-ASCII-whitespace control character in bearer: the signer refuses it,
    // while the verifier rejects only empty or ASCII-whitespace bearer values.
    let ctrl_bearer = "canary\x07bearer";
    let err = signer
        .sign_at(&direct_page_party_input(), ctrl_bearer, IAT, EXP)
        .await
        .expect_err("signer must refuse control characters in bearer");
    assert_eq!(err, CallContextSigningError::InvalidBearer);
    assert_eq!(err.reason(), "invalid-bearer");

    let mut extra_header = Map::new();
    extra_header.insert(
        "typ".to_owned(),
        Value::String(CALL_CONTEXT_TOKEN_TYPE.to_owned()),
    );
    let payload = serde_json::to_vec(&json!({
        "txn": SYNTHETIC_TXN,
        "sub": SYNTHETIC_PERSON_SUB,
        "aud": TRUST_DOMAIN,
        "iat": IAT,
        "exp": EXP,
        "ath": access_token_hash(ctrl_bearer),
        "tctx": {
            "audience": PRODUCT_AUDIENCE,
            "actingFor": {
                "register": PRODUCT_AUDIENCE,
                "party": SYNTHETIC_PARTY
            }
        },
        "rctx": {
            "callerKind": "person",
            "via": "page",
            "signIn": "citizen",
            "signInIssuer": SIGN_IN_ISSUER
        }
    }))
    .expect("serialize payload");
    let token = sign_compact_jws(extra_header, &payload, &local)
        .await
        .expect("sign compact JWS");

    let verified = verifier
        .verify_token_at(&token, PRODUCT_AUDIENCE, ctrl_bearer, NOW)
        .expect("verifier rejects only empty or ASCII-whitespace bearer values when ath matches");
    assert_eq!(verified.call_id, SYNTHETIC_TXN);
}

fn generate_ml_dsa_65_key(kid: &str) -> PrivateJwk {
    let mut key =
        generate_private_jwk(GeneratedKeyAlgorithm::MlDsa65).expect("generate ML-DSA-65 key");
    key.kid = Some(kid.to_owned());
    key
}

/// RFC 9964 Appendix A.1 example keys (ML-DSA-44, ML-DSA-65, ML-DSA-87),
/// shared with the crypto crate's own tests.
fn rfc9964_private_key(alg: &str, kid: &str) -> PrivateJwk {
    let document: Value = serde_json::from_str(include_str!(
        "../../../../registry-platform-crypto/tests/fixtures/rfc9964-jose-examples.json"
    ))
    .expect("RFC 9964 examples");
    let mut jwk = document["examples"]
        .as_array()
        .expect("examples")
        .iter()
        .map(|example| example["jwk"].clone())
        .find(|jwk| jwk["alg"] == alg)
        .expect("example for alg");
    jwk["kid"] = json!(kid);
    PrivateJwk::parse(&jwk.to_string()).expect("RFC 9964 example key")
}

/// Re-sign `token`'s payload under a protected header naming `alg` and `kid`,
/// with `signer`'s key, whatever algorithm that key has.
async fn resign_with_header(token: &str, signer: &LocalJwkSigner, alg: &str, kid: &str) -> String {
    let payload = token.split('.').nth(1).expect("payload segment");
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({"alg": alg, "typ": CALL_CONTEXT_TOKEN_TYPE, "kid": kid}))
            .expect("header"),
    );
    let input = format!("{header}.{payload}");
    let signature = signer.sign(input.as_bytes()).await.expect("sign");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[tokio::test]
async fn ml_dsa_65_is_an_opt_in_beside_es256() {
    let pq_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_ml_dsa_65_key("ctx-pq-1"))
            .expect("ML-DSA-65 signer");
    assert_eq!(pq_signer.public_jwk().kty, "AKP");
    assert_eq!(pq_signer.public_jwk().alg.as_deref(), Some("ML-DSA-65"));
    assert!(format!("{pq_signer:?}").contains("MlDsa65"));
    let es_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-es-1"))
            .expect("ES256 signer");
    assert!(format!("{es_signer:?}").contains("Es256"));

    // One pinned set holds both keys; each token verifies under its own key.
    let verifier = build_verifier_from_signers(&[&es_signer, &pq_signer]);
    assert_eq!(verifier.key_set().len(), 2);
    for (signer, alg) in [(&pq_signer, "ML-DSA-65"), (&es_signer, "ES256")] {
        let token = signer
            .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
            .await
            .expect("sign");
        let (header, _, _) = decode_compact_parts(token.as_str());
        assert_eq!(header["alg"], alg);
        assert_eq!(header["kid"], signer.key_id());
        verifier
            .verify_token_at(token.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
            .expect("token verifies under its own key");
    }

    // A provider-backed ML-DSA-65 signer works through `new` too.
    let provider = Arc::new(StubSigningProvider::from_key(generate_ml_dsa_65_key(
        "ctx-pq-2",
    )));
    CallContextSigner::new(TRUST_DOMAIN, provider).expect("ML-DSA-65 provider signer");

    // The Session public JWKS output shape: the AKP key has no private member.
    let published = serde_json::to_value(pq_signer.public_jwk()).expect("public JWK");
    assert!(published.get("priv").is_none());
    assert_eq!(published["pub"].as_str().map(str::len), Some(2603));
}

#[tokio::test]
async fn header_algorithm_must_equal_the_algorithm_of_the_kid_key() {
    let pq_key = generate_ml_dsa_65_key("ctx-pq");
    let es_key = generate_es256_key("ctx-es");
    let pq_local = LocalJwkSigner::new(pq_key.clone()).expect("pq local");
    let es_local = LocalJwkSigner::new(es_key.clone()).expect("es local");
    let pq_signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, pq_key).expect("pq");
    let es_signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, es_key).expect("es");
    let verifier = build_verifier_from_signers(&[&es_signer, &pq_signer]);
    let genuine = es_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign")
        .into_token();

    // A header naming another algorithm than the key its kid resolves to is
    // refused before any signature check; a header that agrees with that key
    // still needs that key's signature.
    let not_allowed = CallContextVerificationError::AlgorithmNotAllowed;
    let bad_signature = CallContextVerificationError::SignatureInvalid;
    for (case, signer, alg, kid, expected) in [
        (
            "es-signed-pq-alg-es-kid",
            &es_local,
            "ML-DSA-65",
            "ctx-es",
            not_allowed,
        ),
        (
            "es-signed-pq-alg-pq-kid",
            &es_local,
            "ML-DSA-65",
            "ctx-pq",
            bad_signature,
        ),
        (
            "pq-signed-es-alg-pq-kid",
            &pq_local,
            "ES256",
            "ctx-pq",
            not_allowed,
        ),
        (
            "pq-signed-es-alg-es-kid",
            &pq_local,
            "ES256",
            "ctx-es",
            bad_signature,
        ),
        (
            "pq-signed-pq-alg-es-kid",
            &pq_local,
            "ML-DSA-65",
            "ctx-es",
            not_allowed,
        ),
        (
            "es-signed-es-alg-pq-kid",
            &es_local,
            "ES256",
            "ctx-pq",
            not_allowed,
        ),
    ] {
        let forged = resign_with_header(&genuine, signer, alg, kid).await;
        assert_eq!(
            verifier.verify_token_at(&forged, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW),
            Err(expected),
            "case `{case}`"
        );
    }

    // ML-DSA-44 and ML-DSA-87 tokens are refused even when signed by such a
    // key and naming a pinned kid. An ML-DSA-87 signature is longer than any
    // allowed algorithm produces, so it is refused before decoding.
    for (alg, expected) in [
        (
            "ML-DSA-44",
            CallContextVerificationError::AlgorithmNotAllowed,
        ),
        ("ML-DSA-87", CallContextVerificationError::MalformedToken),
    ] {
        let other = LocalJwkSigner::new(rfc9964_private_key(alg, "ctx-pq")).expect("other");
        let forged = resign_with_header(&genuine, &other, alg, "ctx-pq").await;
        assert_eq!(
            verifier.verify_token_at(&forged, PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW),
            Err(expected),
            "{alg}"
        );
    }
}

#[tokio::test]
async fn only_es256_and_ml_dsa_65_keys_are_accepted() {
    for alg in ["ML-DSA-44", "ML-DSA-87"] {
        let key = rfc9964_private_key(alg, "ctx-other");
        let public = key.public();
        assert_eq!(
            CallContextSigner::from_private_jwk(TRUST_DOMAIN, key.clone()).unwrap_err(),
            CallContextSignerConfigError::UnsupportedAlgorithm,
            "{alg} private key"
        );
        let provider = Arc::new(LocalJwkSigner::new(key).expect("local"));
        assert_eq!(
            CallContextSigner::new(TRUST_DOMAIN, provider).unwrap_err(),
            CallContextSignerConfigError::UnsupportedAlgorithm,
            "{alg} provider"
        );
        let err = CallContextVerifier::from_jwks_bytes(TRUST_DOMAIN, &jwks_bytes(&[public]))
            .expect_err("key set refuses the key");
        assert!(
            matches!(
                err,
                crate::call_context::CallContextVerifierConfigError::KeySet(
                    crate::call_context::CallContextKeySetError::UnsupportedKeyAlgorithm { key: 0 }
                )
            ),
            "{alg}: {err:?}"
        );
    }

    let pq = generate_ml_dsa_65_key("ctx-pq").public();
    let mut pq_value = serde_json::to_value(&pq).expect("value");
    let seed_free = pq_value.clone();
    for (case, mutate) in [
        ("missing-alg", json!({"alg": null})),
        ("es256-alg", json!({"alg": "ES256"})),
        ("ec-kty", json!({"kty": "EC"})),
        ("extra-crv", json!({"crv": "P-256"})),
    ] {
        pq_value = seed_free.clone();
        for (member, value) in mutate.as_object().expect("object") {
            if value.is_null() {
                pq_value.as_object_mut().expect("object").remove(member);
            } else {
                pq_value[member] = value.clone();
            }
        }
        let bytes = serde_json::to_vec(&json!({"keys": [pq_value]})).expect("jwks");
        let err = CallContextVerifier::from_jwks_bytes(TRUST_DOMAIN, &bytes)
            .expect_err(&format!("case `{case}`"));
        assert!(
            matches!(
                err,
                crate::call_context::CallContextVerifierConfigError::KeySet(
                    crate::call_context::CallContextKeySetError::UnsupportedKeyAlgorithm { .. }
                        | crate::call_context::CallContextKeySetError::InvalidPublicKey { .. }
                )
            ),
            "case `{case}`: {err:?}"
        );
    }
}

#[tokio::test]
async fn largest_ml_dsa_65_call_context_fits_the_shared_limits() {
    let max_kid = "k".repeat(MAX_CALL_CONTEXT_KID_BYTES);
    let signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_ml_dsa_65_key(&max_kid))
            .expect("ML-DSA-65 signer with 1024-byte kid");
    let verifier = build_verifier_from_signers(&[&signer]);
    let base = signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("baseline signs");
    let base_payload_len = URL_SAFE_NO_PAD
        .decode(base.as_str().split('.').nth(1).expect("payload"))
        .expect("payload")
        .len();
    let mut input = direct_page_party_input();
    input
        .call_id
        .push_str(&"a".repeat(CALL_CONTEXT_JWS_LIMITS.max_payload_bytes - base_payload_len));
    let token = signer
        .sign_at(&input, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("largest ML-DSA-65 call context signs");
    verifier
        .verify_token_at(token.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("largest ML-DSA-65 call context verifies");

    // The compact bound leaves room for an ML-DSA-87 signature over the
    // largest header and payload, so moving to that set changes no limit.
    let encoded = |bytes: usize| bytes.div_ceil(3) * 4;
    assert!(
        CALL_CONTEXT_JWS_LIMITS.max_compact_bytes
            >= encoded(CALL_CONTEXT_JWS_LIMITS.max_header_bytes)
                + encoded(CALL_CONTEXT_JWS_LIMITS.max_payload_bytes)
                + encoded(4627)
                + 2
    );
}

#[tokio::test]
async fn ml_dsa_65_txn_token_is_refused_by_access_token_verifier() {
    let es_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-at-es"))
            .expect("ES256 signer");
    let pq_signer =
        CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_ml_dsa_65_key("ctx-at-pq"))
            .expect("ML-DSA-65 signer");
    let signed = pq_signer
        .sign_at(&direct_page_party_input(), SYNTHETIC_BEARER, IAT, EXP)
        .await
        .expect("sign");
    let jwks: JwkSet = serde_json::from_slice(&jwks_bytes(&[es_signer.public_jwk().clone()]))
        .expect("parse public JWKS into JwkSet");
    let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
    let cfg = TokenVerifierConfig::access_token_profile(
        TRUST_DOMAIN,
        vec![TRUST_DOMAIN.to_owned()],
        vec![Algorithm::ES256],
        vec!["at+jwt".to_owned(), "JWT".to_owned()],
    );
    let access_verifier = TokenVerifier::new(cfg, fetcher);
    access_verifier
        .verify(signed.as_str())
        .await
        .expect_err("access-token verifier must refuse an ML-DSA-65 Txn-Token");
}

#[tokio::test]
async fn direct_page_roles_are_bound_to_the_bearer_and_stay_out_of_the_journal() {
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-k1"))
        .expect("signer");
    let verifier = build_verifier_from_signers(&[&signer]);
    let input = signing_input(
        PRODUCT_AUDIENCE,
        CallContextCall::DirectPageWithRoles {
            person: person_caller(),
            person_roles: BTreeSet::from(["officer".to_owned(), "clerk".to_owned()]),
        },
    );
    let mut details = CallContextDetails {
        context_id: Some("one-call".to_owned()),
        sign_in_external: Some(false),
        product_issuer: Some(SIGN_IN_ISSUER.to_owned()),
    };
    let signed = signer
        .sign_detailed_at(&input, &details, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .unwrap();
    for other in [
        verifier.clone(),
        verifier.clone().accept_direct_page_without_party(),
    ] {
        assert!(other
            .verify_token_at(signed.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
            .is_err());
    }
    let verifier = verifier.accept_direct_page_with_roles();
    let verified = verifier
        .verify_token_at(signed.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .unwrap();
    assert_eq!(
        verified.person().unwrap().person_roles.as_ref().unwrap(),
        &["clerk", "officer"]
    );
    assert!(verified.function.is_none() && verified.acting_for.is_none());
    assert!(verifier
        .verify_token_at(signed.as_str(), PRODUCT_AUDIENCE, "different", NOW)
        .is_err());
    let record = serde_json::to_value(verified.to_audit(None).unwrap()).unwrap();
    assert_eq!(
        record,
        json!({"callId": SYNTHETIC_TXN, "callerKind": "person", "via": "page", "signIn": "citizen"})
    );
    assert!(!format!("{verified:?}").contains("officer"));
    details.sign_in_external = Some(true);
    let external = signer
        .sign_detailed_at(&input, &details, SYNTHETIC_BEARER, IAT, EXP)
        .await
        .unwrap();
    let verified = verifier
        .verify_token_at(external.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .unwrap();
    let person = verified.person().unwrap();
    assert_eq!(person.sign_in_external, Some(true));
    assert_eq!(person.person_roles.as_ref().unwrap(), &["clerk", "officer"]);
    assert!(!format!("{verified:?}").contains("officer"));
}

#[tokio::test]
async fn details_are_signed_beside_the_input_and_only_when_given() {
    let signer = CallContextSigner::from_private_jwk(TRUST_DOMAIN, generate_es256_key("ctx-k1"))
        .expect("signer");
    let verifier = build_verifier_from_signers(&[&signer]);
    let person = person_function_input("submit-form", PRODUCT_AUDIENCE, Some("lookup"), None);
    let machine = machine_input(None, Some("lookup"));
    let details = CallContextDetails {
        context_id: Some("context-1".to_owned()),
        sign_in_external: Some(false),
        product_issuer: Some("https://products.example".to_owned()),
    };

    let signed = signer
        .sign_detailed_at(&person, &details, SYNTHETIC_BEARER, NOW, NOW + 60)
        .await
        .expect("sign with details");
    let verified = verifier
        .verify_token_at(signed.as_str(), PRODUCT_AUDIENCE, SYNTHETIC_BEARER, NOW)
        .expect("verify");
    assert_eq!(verified.context_id.as_deref(), Some("context-1"));
    let named = verified.person().unwrap();
    assert_eq!(named.sign_in_external, Some(false));
    assert_eq!(
        named.product_issuer.as_deref(),
        Some("https://products.example")
    );

    let plain = signer
        .sign_at(&person, SYNTHETIC_BEARER, NOW, NOW + 60)
        .await
        .expect("sign without details");
    let (_, payload, _) = decode_compact_parts(plain.as_str());
    assert!(payload.get("jti").is_none() && payload["rctx"].get("signInExternal").is_none());
    assert!(payload["rctx"].get("productIssuer").is_none());

    assert_eq!(
        signer
            .sign_detailed_at(&machine, &details, SYNTHETIC_BEARER, NOW, NOW + 60)
            .await
            .expect_err("a service has no sign-in"),
        CallContextSigningError::InvalidClaims(CallContextValidationError::DisallowedClaim(
            "rctx.signInExternal"
        ))
    );
}
