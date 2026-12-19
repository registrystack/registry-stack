// SPDX-License-Identifier: Apache-2.0
//! ML-DSA (RFC 9964) keys, signatures and compact JWS.
//!
//! `fixtures/rfc9964-jose-examples.json` holds the RFC's Appendix A.1 JOSE
//! examples verbatim. `fixtures/ml-dsa-openssl.json` holds keys OpenSSL 4.1.1
//! derived from a fixed seed, OpenSSL signatures for each set, and signatures
//! this crate produced that `openssl pkeyutl -verify` accepted.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use registry_platform_crypto::jws::{
    parse_compact_jws, parse_compact_jws_for, sign_compact_jws, JwsError, JwsLimits,
};
use registry_platform_crypto::{
    generate_private_jwk, sign, verify, CryptoError, GeneratedKeyAlgorithm, JwkError,
    LocalJwkSigner, PrivateJwk, PublicJwk, SigningAlgorithm, SigningProvider,
};
use serde_json::{json, Map, Value};

const ML_DSA: [(SigningAlgorithm, &str, usize, usize); 3] = [
    (SigningAlgorithm::MlDsa44, "ML-DSA-44", 1312, 2420),
    (SigningAlgorithm::MlDsa65, "ML-DSA-65", 1952, 3309),
    (SigningAlgorithm::MlDsa87, "ML-DSA-87", 2592, 4627),
];

/// Every ML-DSA parameter set, as a caller that allows them all states it.
const ALL_ML_DSA: [SigningAlgorithm; 3] = [
    SigningAlgorithm::MlDsa44,
    SigningAlgorithm::MlDsa65,
    SigningAlgorithm::MlDsa87,
];

fn rfc_examples() -> Vec<Value> {
    let document: Value =
        serde_json::from_str(include_str!("fixtures/rfc9964-jose-examples.json")).unwrap();
    document["examples"].as_array().unwrap().clone()
}

fn openssl_vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/ml-dsa-openssl.json")).unwrap()
}

fn openssl_key(alg: &str) -> Value {
    openssl_vectors()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["alg"] == alg)
        .unwrap()
        .clone()
}

fn private_json(alg: &str) -> Value {
    let key = openssl_key(alg);
    json!({"kty": "AKP", "alg": alg, "kid": "k1", "pub": key["pub"], "priv": key["priv"]})
}

fn public_json(alg: &str) -> Value {
    let key = openssl_key(alg);
    json!({"kty": "AKP", "alg": alg, "kid": "k1", "pub": key["pub"]})
}

fn decode(value: &Value) -> Vec<u8> {
    B64.decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn rfc9964_examples_parse_verify_and_give_the_rfc_thumbprints() {
    let examples = rfc_examples();
    assert_eq!(examples.len(), 3);
    for (example, (algorithm, name, pub_len, sig_len)) in examples.iter().zip(ML_DSA) {
        let jwk = &example["jwk"];
        assert_eq!(jwk["alg"], name);
        let private = PrivateJwk::parse(&jwk.to_string()).expect(name);
        assert_eq!(private.algorithm().unwrap(), algorithm);
        let public = private.public();
        assert_eq!(public.kty, "AKP");
        assert_eq!(decode(&json!(public.pub_key)).len(), pub_len);
        // The RFC's `kid` is the RFC 7638 thumbprint over alg, kty and pub.
        assert_eq!(
            public.jkt().unwrap(),
            jwk["kid"].as_str().unwrap(),
            "{name}"
        );

        let mut public_value = jwk.clone();
        public_value.as_object_mut().unwrap().remove("priv");
        let parsed_public = PublicJwk::parse(&public_value.to_string()).expect(name);
        assert_eq!(parsed_public, public);

        let token = example["jws"].as_str().unwrap();
        let parsed = parse_compact_jws_for(token, &JwsLimits::default(), &ALL_ML_DSA).expect(name);
        assert_eq!(parsed.algorithm().unwrap(), algorithm);
        let payload = parsed.verify(&parsed_public, &[algorithm]).expect(name);
        assert_eq!(
            payload,
            "It\u{2019}s a dangerous business, Frodo, going out your door.".as_bytes()
        );
        assert_eq!(
            B64.decode(token.rsplit('.').next().unwrap()).unwrap().len(),
            sig_len
        );
    }
}

#[tokio::test]
async fn rfc9964_keys_sign_jws_that_verify_under_their_public_halves() {
    for example in rfc_examples() {
        let private = PrivateJwk::parse(&example["jwk"].to_string()).unwrap();
        let algorithm = private.algorithm().unwrap();
        let signer = LocalJwkSigner::new(private).unwrap();
        assert_eq!(signer.algorithm(), algorithm);
        let token = sign_compact_jws(Map::new(), b"registry", &signer)
            .await
            .unwrap();
        let parsed = parse_compact_jws_for(&token, &JwsLimits::default(), &ALL_ML_DSA).unwrap();
        assert_eq!(parsed.header()["alg"], algorithm.jwa_name());
        assert_eq!(
            parsed.verify(&signer.public_jwk(), &[algorithm]).unwrap(),
            b"registry"
        );
    }
}

#[test]
fn openssl_seed_derivation_matches_and_openssl_signatures_verify() {
    let vectors = openssl_vectors();
    let message = decode(&vectors["message"]);
    for (algorithm, name, _, _) in ML_DSA {
        // Parsing refuses a `pub` that the seed does not derive, so this
        // proves AWS-LC and OpenSSL expand the seed to the same key.
        let private = PrivateJwk::parse(&private_json(name).to_string()).expect(name);
        assert_eq!(private.algorithm().unwrap(), algorithm);
        let public = PublicJwk::parse(&public_json(name).to_string()).expect(name);
        let signature = sign(&message, &private).unwrap();
        verify(&message, &signature, &public).expect(name);
    }
    for (_, name, _, _) in ML_DSA {
        let public = PublicJwk::parse(&public_json(name).to_string()).unwrap();
        let openssl_signature = decode(&vectors["opensslSignatures"][name]);
        verify(&message, &openssl_signature, &public).expect("OpenSSL signature verifies");
        let ours = decode(&vectors["registrySignatures"][name]);
        verify(&message, &ours, &public).expect("recorded signature verifies");
    }
}

#[test]
fn signing_is_hedged_and_each_signature_verifies() {
    let private = PrivateJwk::parse(&private_json("ML-DSA-65").to_string()).unwrap();
    let public = private.public();
    let first = sign(b"m", &private).unwrap();
    let second = sign(b"m", &private).unwrap();
    assert_ne!(
        first, second,
        "FIPS 204 hedged signing uses fresh randomness"
    );
    verify(b"m", &first, &public).unwrap();
    verify(b"m", &second, &public).unwrap();
    assert!(matches!(
        verify(b"n", &first, &public),
        Err(CryptoError::InvalidSignature)
    ));
}

#[test]
fn generated_ml_dsa_65_keys_carry_alg_and_thumbprint_kid() {
    let private = generate_private_jwk(GeneratedKeyAlgorithm::MlDsa65).unwrap();
    assert_eq!(private.kty, "AKP");
    assert_eq!(private.alg.as_deref(), Some("ML-DSA-65"));
    assert_eq!(private.kid, Some(private.public().jkt().unwrap()));
    let reparsed = PrivateJwk::parse(
        &serde_json::to_string(&json!({
            "kty": private.kty,
            "alg": private.alg,
            "kid": private.kid,
            "pub": private.pub_key,
            "priv": private.priv_key,
        }))
        .unwrap(),
    )
    .unwrap();
    let signature = sign(b"x", &reparsed).unwrap();
    verify(b"x", &signature, &private.public()).unwrap();
}

#[test]
fn private_members_stay_private() {
    let json = private_json("ML-DSA-65");
    let seed = json["priv"].as_str().unwrap().to_owned();
    let private = PrivateJwk::parse(&json.to_string()).unwrap();
    let debug = format!("{private:?}");
    assert!(!debug.contains(&seed), "Debug leaks the seed");
    let serialized = serde_json::to_string(&private).unwrap();
    assert!(!serialized.contains(&seed));
    assert!(!serialized.contains("\"priv\""));
    let public = serde_json::to_value(private.public()).unwrap();
    assert_eq!(public, public_json("ML-DSA-65"));
    let signer = LocalJwkSigner::new(private).unwrap();
    assert!(!format!("{signer:?}").contains(&seed));
}

fn assert_value_free(error: &dyn std::fmt::Display, debug: &str, secrets: &[&str]) {
    let display = error.to_string();
    // An empty member is a substring of everything and carries no value.
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        assert!(
            !display.contains(secret),
            "Display leaks a value: {display}"
        );
        assert!(!debug.contains(secret), "Debug leaks a value: {debug}");
    }
}

fn private_refused(value: &Value) -> JwkError {
    let error = PrivateJwk::parse(&value.to_string()).expect_err(&value["alg"].to_string());
    let secrets = [
        value["pub"].as_str().unwrap_or("<none>"),
        value["priv"].as_str().unwrap_or("<none>"),
    ];
    assert_value_free(&error, &format!("{error:?}"), &secrets);
    error
}

fn public_refused(value: &Value) -> JwkError {
    let error = PublicJwk::parse(&value.to_string()).expect_err(&value.to_string());
    let secrets = [
        value["pub"].as_str().unwrap_or("<none>"),
        value["priv"].as_str().unwrap_or("<none>"),
    ];
    assert_value_free(&error, &format!("{error:?}"), &secrets);
    error
}

#[test]
fn keys_that_do_not_fit_their_algorithm_are_refused() {
    // A seed whose derived public key is not the stated `pub`.
    let mut mismatched = private_json("ML-DSA-65");
    mismatched["priv"] = json!(B64.encode([7_u8; 32]));
    private_refused(&mismatched);

    // A `pub` of another parameter set's length.
    let mut wrong_length = public_json("ML-DSA-65");
    wrong_length["pub"] = openssl_key("ML-DSA-44")["pub"].clone();
    public_refused(&wrong_length);
    let mut wrong_length = private_json("ML-DSA-65");
    wrong_length["pub"] = openssl_key("ML-DSA-87")["pub"].clone();
    private_refused(&wrong_length);

    // A seed that is not 32 bytes.
    for len in [31, 33, 0] {
        let mut seed = private_json("ML-DSA-65");
        seed["priv"] = json!(B64.encode(vec![1_u8; len]));
        private_refused(&seed);
    }

    // The expanded FIPS 204 private key is not the RFC 9964 encoding.
    let mut expanded = private_json("ML-DSA-65");
    expanded["priv"] = json!(B64.encode(vec![1_u8; 4032]));
    private_refused(&expanded);

    // An AKP key must name its algorithm; nothing is inferred.
    let mut no_alg = public_json("ML-DSA-65");
    no_alg.as_object_mut().unwrap().remove("alg");
    public_refused(&no_alg);

    // An AKP key may not carry another algorithm, and another key type may
    // not carry an ML-DSA algorithm.
    let mut es256 = public_json("ML-DSA-65");
    es256["alg"] = json!("ES256");
    public_refused(&es256);
    let mut ec = public_json("ML-DSA-65");
    ec["kty"] = json!("EC");
    public_refused(&ec);
    let mut okp = private_json("ML-DSA-65");
    okp["kty"] = json!("OKP");
    private_refused(&okp);

    // AKP keys carry only alg, pub and priv as key material.
    for (member, value) in [
        ("crv", "P-256"),
        ("x", "AAAA"),
        ("d", "AAAA"),
        ("n", "AAAA"),
    ] {
        let mut extra = private_json("ML-DSA-65");
        extra[member] = json!(value);
        private_refused(&extra);
    }
    let mut extra = public_json("ML-DSA-65");
    extra["y"] = json!("AAAA");
    public_refused(&extra);

    // A public JWK never carries the seed.
    public_refused(&private_json("ML-DSA-65"));
}

#[test]
fn akp_members_on_other_key_types_are_refused() {
    let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let mut public = serde_json::to_value(es256.public()).unwrap();
    public["pub"] = openssl_key("ML-DSA-65")["pub"].clone();
    public_refused(&public);
}

#[test]
fn truncated_extended_and_foreign_signatures_are_refused() {
    let private = PrivateJwk::parse(&private_json("ML-DSA-65").to_string()).unwrap();
    let public = private.public();
    let signature = sign(b"payload", &private).unwrap();
    assert_eq!(signature.len(), 3309);
    let mut longer = signature.clone();
    longer.push(0);
    for bad in [&signature[..signature.len() - 1], &longer[..], &[][..]] {
        let error = verify(b"payload", bad, &public).unwrap_err();
        assert!(matches!(error, CryptoError::InvalidSignature), "{error:?}");
    }
    // An ML-DSA-87 key never verifies an ML-DSA-65 signature.
    let other = PrivateJwk::parse(&private_json("ML-DSA-87").to_string()).unwrap();
    assert!(verify(b"payload", &signature, &other.public()).is_err());
}

#[tokio::test]
async fn jws_allow_lists_and_header_algorithm_stay_binding() {
    let signer =
        LocalJwkSigner::new(PrivateJwk::parse(&private_json("ML-DSA-65").to_string()).unwrap())
            .unwrap();
    let public = signer.public_jwk();
    let token = sign_compact_jws(Map::new(), b"{}", &signer).await.unwrap();
    let parsed = parse_compact_jws_for(&token, &JwsLimits::default(), &ALL_ML_DSA).unwrap();

    // An ES256-only (or any classical-only) caller refuses the ML-DSA token.
    for allowed in [
        &[SigningAlgorithm::Es256][..],
        &[
            SigningAlgorithm::EdDsa,
            SigningAlgorithm::Es256,
            SigningAlgorithm::Rs256,
        ][..],
        &[SigningAlgorithm::MlDsa44, SigningAlgorithm::MlDsa87][..],
    ] {
        assert_eq!(
            parsed.verify(&public, allowed).unwrap_err(),
            JwsError::AlgorithmNotAllowed
        );
    }

    // A header naming another ML-DSA set than the key's is refused before
    // any signature check, even when both are allowed.
    let (_, rest) = token.split_once('.').unwrap();
    for alg in ["ML-DSA-44", "ML-DSA-87", "ES256"] {
        let header =
            B64.encode(serde_json::to_vec(&json!({"alg": alg, "kid": signer.key_id()})).unwrap());
        let forged = format!("{header}.{rest}");
        let parsed = parse_compact_jws_for(&forged, &JwsLimits::default(), &ALL_ML_DSA).unwrap();
        let every = [
            SigningAlgorithm::Es256,
            SigningAlgorithm::MlDsa44,
            SigningAlgorithm::MlDsa65,
            SigningAlgorithm::MlDsa87,
        ];
        assert_eq!(
            parsed.verify(&public, &every).unwrap_err(),
            JwsError::AlgorithmMismatch,
            "{alg}"
        );
    }

    // An ES256 key refuses an ML-DSA header.
    let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    assert_eq!(
        parsed
            .verify(&es256.public(), &[SigningAlgorithm::MlDsa65])
            .unwrap_err(),
        JwsError::AlgorithmMismatch
    );
}

#[test]
fn jws_signature_bound_fits_ml_dsa_87_and_no_more() {
    let examples = rfc_examples();
    let token = examples[2]["jws"].as_str().unwrap();
    let (input, signature) = token.rsplit_once('.').unwrap();
    assert_eq!(signature.len(), 6170, "ML-DSA-87 signature in base64url");
    parse_compact_jws_for(token, &JwsLimits::default(), &ALL_ML_DSA).expect("ML-DSA-87 fits");
    // One character more than the largest supported signature.
    let oversized = format!("{input}.{signature}A");
    assert_eq!(
        parse_compact_jws_for(&oversized, &JwsLimits::default(), &ALL_ML_DSA).unwrap_err(),
        JwsError::TooLarge
    );
    // A caller that allows no ML-DSA keeps the classical bound.
    for allowed in [&[][..], &[SigningAlgorithm::Es256]] {
        assert_eq!(
            parse_compact_jws_for(token, &JwsLimits::default(), allowed).unwrap_err(),
            JwsError::TooLarge
        );
    }
    assert_eq!(
        parse_compact_jws(token, &JwsLimits::default()).unwrap_err(),
        JwsError::TooLarge
    );
}
