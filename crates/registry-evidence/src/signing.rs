//! Evidence-owned flattened JWS construction and key publication.

use std::{collections::BTreeSet, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_evidence_verifier::status_list::STATUS_LIST_JWT_TYP;
use registry_platform_crypto::{
    verify, KeyReadiness, PublicJwk, SigningAlgorithm, SigningError as ProviderSigningError,
    SigningProvider,
};
use registry_platform_sdjwt::{SdJwtError, SdJwtIssuanceInput, SdJwtIssuer};
use registry_platform_x509::{CertifiedSigner, ChainPolicy, X509Error, X5cChain};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::{
    model::{FlattenedJws, JwksDocument},
    EVIDENCE_JWS_CTY, EVIDENCE_JWS_TYP,
};

const MAX_KEY_ID_BYTES: usize = 256;
const MAX_PUBLISHED_KEYS: usize = 33;
const SIGNING_SELF_TEST_MESSAGE: &[u8] = b"registry-evidence-signing-readiness-v1";

#[derive(Debug, Error)]
pub enum EvidenceSigningError {
    #[error("the configured signing algorithm is not allowed")]
    Algorithm,
    #[error("the configured signing key identifier is invalid")]
    KeyId,
    #[error("the signing key identifier does not match the configured active key")]
    ActiveKeyId,
    #[error("the signing provider is unavailable")]
    Provider(#[from] ProviderSigningError),
    #[error("the signing provider failed its startup self-test")]
    SelfTest,
    #[error("the protected header could not be serialized")]
    HeaderSerialization(#[source] serde_json::Error),
    #[error("the evidence payload could not be serialized")]
    PayloadSerialization(#[source] serde_json::Error),
    #[error("the published key set contains an invalid or duplicate key identifier")]
    PublishedKey,
    #[error("the published key set could not be serialized")]
    KeySerialization(#[source] serde_json::Error),
    #[error("the SD-JWT VC serialization could not be produced")]
    SdJwtVc(#[source] SdJwtError),
    #[error("the signing certificate chain could not be parsed")]
    CertificateChain,
    #[error("the signing certificate leaf does not certify the active signing key")]
    CertificateKey,
    #[error("a certificate in the signing certificate chain is not valid at startup")]
    CertificateNotValid,
    #[error("the signing certificate chain is longer than the chain policy allows")]
    CertificateChainTooLong,
}

/// Most certificates a signing chain may carry: the leaf, the intermediates
/// the platform chain policy allows, and one shipped trust anchor.
pub fn maximum_certificate_chain_length() -> usize {
    usize::from(ChainPolicy::default().max_path_length) + 2
}

/// The protected header of a Status List Token (status-list-profile.yaml,
/// token header): `x5c` exactly when the credential signer is certified.
#[derive(Debug, Serialize)]
struct StatusListHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5c: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct ProtectedHeader<'a> {
    alg: &'static str,
    kid: &'a str,
    typ: &'static str,
    cty: &'static str,
}

/// Evidence's single active ES256/P-256 signer.
pub struct EvidenceSigner {
    provider: Arc<dyn SigningProvider>,
    /// The certificate chain certifying the active key, when the deployment
    /// configures one.
    certified: Option<CertifiedSigner>,
    recovery_probe: Mutex<()>,
    metrics: Option<Arc<crate::observability::DependencyMetrics>>,
}

impl std::fmt::Debug for EvidenceSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvidenceSigner")
            .field("algorithm", &self.provider.algorithm())
            .field("key_id", &self.provider.key_id())
            .finish_non_exhaustive()
    }
}

impl EvidenceSigner {
    pub async fn initialize(
        provider: Arc<dyn SigningProvider>,
        configured_active_key_id: &str,
    ) -> Result<Self, EvidenceSigningError> {
        validate_provider(provider.as_ref(), configured_active_key_id)?;

        let signature = provider.sign(SIGNING_SELF_TEST_MESSAGE).await?;
        verify(
            SIGNING_SELF_TEST_MESSAGE,
            &signature,
            &provider.public_jwk(),
        )
        .map_err(|_| EvidenceSigningError::SelfTest)?;

        Ok(Self {
            provider,
            certified: None,
            recovery_probe: Mutex::new(()),
            metrics: None,
        })
    }

    /// Bind the certificate chain (leaf first) that certifies the active key.
    ///
    /// Refused: a chain longer than the platform chain policy allows, a leaf
    /// whose public key is not the signing key, and any certificate that is
    /// not valid at `now` (Unix seconds). The chain is not validated to a
    /// trust anchor here; relying parties do that against their own anchors.
    pub fn with_certificate_chain(
        mut self,
        chain: X5cChain,
        now: i64,
    ) -> Result<Self, EvidenceSigningError> {
        if chain.len() > maximum_certificate_chain_length() {
            return Err(EvidenceSigningError::CertificateChainTooLong);
        }
        for encoded in chain.to_x5c() {
            let der = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| EvidenceSigningError::CertificateChain)?;
            if !certificate_is_valid_at(&der, now)? {
                return Err(EvidenceSigningError::CertificateNotValid);
            }
        }
        let certified = CertifiedSigner::new(Arc::clone(&self.provider), chain).map_err(
            |error| match error {
                X509Error::SignerKeyMismatch => EvidenceSigningError::CertificateKey,
                _ => EvidenceSigningError::CertificateChain,
            },
        )?;
        self.certified = Some(certified);
        Ok(self)
    }

    /// The `x5c` value (standard base64 DER, leaf first) for the active key,
    /// when a certificate chain is configured.
    pub fn certificate_chain(&self) -> Option<Vec<String>> {
        self.certified.as_ref().map(CertifiedSigner::x5c)
    }

    /// Initialize against the governed active public JWK. Runtime callers use
    /// this boundary so matching a `kid` alone can never substitute different
    /// public key material.
    pub async fn initialize_governed(
        provider: Arc<dyn SigningProvider>,
        expected_public_jwk: &PublicJwk,
    ) -> Result<Self, EvidenceSigningError> {
        let expected_key_id = expected_public_jwk
            .kid
            .as_deref()
            .ok_or(EvidenceSigningError::ActiveKeyId)?;
        if provider.public_jwk() != *expected_public_jwk {
            return Err(EvidenceSigningError::ActiveKeyId);
        }
        Self::initialize(provider, expected_key_id).await
    }

    pub(crate) fn observe(&mut self, metrics: Arc<crate::observability::DependencyMetrics>) {
        self.metrics = Some(metrics);
    }

    pub fn key_id(&self) -> &str {
        self.provider.key_id()
    }

    pub fn public_jwk(&self) -> PublicJwk {
        self.provider.public_jwk()
    }

    /// Report the current signing-provider posture without exposing key data.
    pub fn ready(&self) -> bool {
        self.provider.readiness() == KeyReadiness::Ready
    }

    /// Recover an unavailable provider through the same bounded sign-and-verify
    /// probe used at startup. Healthy providers avoid an extra signing call.
    pub async fn ensure_ready(&self) -> bool {
        if self.ready() {
            return true;
        }
        let Ok(_probe) = self.recovery_probe.try_lock() else {
            return false;
        };
        if self.ready() {
            return true;
        }
        let Ok(signature) = self.provider.sign(SIGNING_SELF_TEST_MESSAGE).await else {
            return false;
        };
        verify(
            SIGNING_SELF_TEST_MESSAGE,
            &signature,
            &self.provider.public_jwk(),
        )
        .is_ok()
            && self.ready()
    }

    /// Serialize and sign the exact JSON representation of a validated Evidence value.
    pub async fn sign_json<T: Serialize>(
        &self,
        evidence: &T,
    ) -> Result<FlattenedJws, EvidenceSigningError> {
        let payload =
            serde_json::to_vec(evidence).map_err(EvidenceSigningError::PayloadSerialization)?;
        self.sign_bytes(&payload).await
    }

    /// Sign exact UTF-8 Evidence JSON bytes as a flattened JWS JSON value.
    pub async fn sign_bytes(
        &self,
        evidence_json: &[u8],
    ) -> Result<FlattenedJws, EvidenceSigningError> {
        let observation = self.metrics.as_ref().map(|metrics| metrics.start());
        let result = async {
            let protected = serde_json::to_vec(&ProtectedHeader {
                alg: "ES256",
                kid: self.provider.key_id(),
                typ: EVIDENCE_JWS_TYP,
                cty: EVIDENCE_JWS_CTY,
            })
            .map_err(EvidenceSigningError::HeaderSerialization)?;

            let protected = URL_SAFE_NO_PAD.encode(protected);
            let payload = URL_SAFE_NO_PAD.encode(evidence_json);
            let signing_input = [protected.as_bytes(), b".", payload.as_bytes()].concat();
            let signature = self.provider.sign(&signing_input).await?;

            Ok(FlattenedJws {
                protected,
                payload,
                signature: URL_SAFE_NO_PAD.encode(signature),
            })
        }
        .await;
        if let Some(observation) = observation {
            use crate::observability::DependencyOutcome as O;
            observation.complete(match &result {
                Ok(_) => O::Success,
                Err(
                    EvidenceSigningError::Provider(_)
                    | EvidenceSigningError::SdJwtVc(SdJwtError::Signing(_) | SdJwtError::Crypto(_)),
                ) => O::Signing,
                Err(_) => O::Serialization,
            });
        }
        result
    }

    /// Serialize the same assertion as a compact SD-JWT VC. The signer is the
    /// one active key already used for the flattened JWS; the profile adds no
    /// second key, algorithm, or key ceremony.
    pub async fn sign_sd_jwt_vc(
        &self,
        input: SdJwtIssuanceInput,
    ) -> Result<String, EvidenceSigningError> {
        let observation = self.metrics.as_ref().map(|metrics| metrics.start());
        let result = async {
            let issuer = match &self.certified {
                Some(certified) => SdJwtIssuer::from_certified_signer(certified.clone()),
                None => SdJwtIssuer::from_signing_provider(Arc::clone(&self.provider)),
            };
            issuer
                .issue(input)
                .await
                .map(|signed| signed.jwt)
                .map_err(EvidenceSigningError::SdJwtVc)
        }
        .await;
        if let Some(observation) = observation {
            use crate::observability::DependencyOutcome as O;
            observation.complete(match &result {
                Ok(_) => O::Success,
                Err(
                    EvidenceSigningError::Provider(_)
                    | EvidenceSigningError::SdJwtVc(SdJwtError::Signing(_) | SdJwtError::Crypto(_)),
                ) => O::Signing,
                Err(_) => O::Serialization,
            });
        }
        result
    }

    /// Sign one Status List Token as a compact JWS with the active key the
    /// SD-JWT VC path uses, its `kid`, and its certificate chain as `x5c`
    /// when one is configured.
    pub async fn sign_status_list(
        &self,
        claims: &crate::status::StatusListClaims,
    ) -> Result<String, EvidenceSigningError> {
        let observation = self.metrics.as_ref().map(|metrics| metrics.start());
        let result = async {
            let header = serde_json::to_vec(&StatusListHeader {
                alg: "ES256",
                kid: self.provider.key_id(),
                typ: STATUS_LIST_JWT_TYP,
                x5c: self.certificate_chain(),
            })
            .map_err(EvidenceSigningError::HeaderSerialization)?;
            let payload =
                serde_json::to_vec(claims).map_err(EvidenceSigningError::PayloadSerialization)?;
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(payload)
            );
            let signature = self.provider.sign(signing_input.as_bytes()).await?;
            Ok(format!(
                "{signing_input}.{}",
                URL_SAFE_NO_PAD.encode(signature)
            ))
        }
        .await;
        if let Some(observation) = observation {
            use crate::observability::DependencyOutcome as O;
            observation.complete(match &result {
                Ok(_) => O::Success,
                Err(EvidenceSigningError::Provider(_)) => O::Signing,
                Err(_) => O::Serialization,
            });
        }
        result
    }
}

pub fn jwks_document(
    active: PublicJwk,
    published: impl IntoIterator<Item = PublicJwk>,
) -> Result<JwksDocument, EvidenceSigningError> {
    jwks_document_with_revocations(active, published, std::iter::empty::<String>())
}

pub fn jwks_document_with_revocations(
    active: PublicJwk,
    published: impl IntoIterator<Item = PublicJwk>,
    revoked: impl IntoIterator<Item = String>,
) -> Result<JwksDocument, EvidenceSigningError> {
    jwks_document_with_certificate_chain(active, None, published, revoked)
}

/// The served key set. The active key's entry carries `x5c` (RFC 7517 section
/// 4.7) when `active_x5c` is given; retired and revoked keys never do.
pub fn jwks_document_with_certificate_chain(
    active: PublicJwk,
    active_x5c: Option<Vec<String>>,
    published: impl IntoIterator<Item = PublicJwk>,
    revoked: impl IntoIterator<Item = String>,
) -> Result<JwksDocument, EvidenceSigningError> {
    let revoked = revoked.into_iter().collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    let mut active_x5c = active_x5c;
    for key in std::iter::once(active).chain(published) {
        if keys.len() == MAX_PUBLISHED_KEYS {
            return Err(EvidenceSigningError::PublishedKey);
        }
        if key.algorithm().ok() != Some(SigningAlgorithm::Es256) {
            return Err(EvidenceSigningError::Algorithm);
        }
        let key_id = key
            .kid
            .as_deref()
            .ok_or(EvidenceSigningError::PublishedKey)?;
        validate_key_id(key_id)?;
        if key.jkt().ok().as_deref() != Some(key_id)
            || revoked.contains(key_id)
            || !seen.insert(key_id.to_owned())
        {
            return Err(EvidenceSigningError::PublishedKey);
        }
        let mut entry =
            serde_json::to_value(key).map_err(EvidenceSigningError::KeySerialization)?;
        if let (Some(x5c), Some(members)) = (active_x5c.take(), entry.as_object_mut()) {
            members.insert("x5c".to_owned(), serde_json::json!(x5c));
        }
        keys.push(entry);
    }
    Ok(JwksDocument { keys })
}

fn certificate_is_valid_at(der: &[u8], now: i64) -> Result<bool, EvidenceSigningError> {
    use x509_cert::{der::Decode as _, Certificate};

    let certificate =
        Certificate::from_der(der).map_err(|_| EvidenceSigningError::CertificateChain)?;
    let validity = certificate.tbs_certificate().validity();
    let seconds = |time: &x509_cert::time::Time| {
        i64::try_from(time.to_unix_duration().as_secs())
            .map_err(|_| EvidenceSigningError::CertificateChain)
    };
    Ok(seconds(&validity.not_before)? <= now && now <= seconds(&validity.not_after)?)
}

fn validate_provider(
    provider: &dyn SigningProvider,
    configured_active_key_id: &str,
) -> Result<(), EvidenceSigningError> {
    if provider.algorithm() != SigningAlgorithm::Es256 {
        return Err(EvidenceSigningError::Algorithm);
    }
    validate_key_id(provider.key_id())?;
    if provider.key_id() != configured_active_key_id {
        return Err(EvidenceSigningError::ActiveKeyId);
    }
    let public = provider.public_jwk();
    if public.algorithm().ok() != Some(SigningAlgorithm::Es256)
        || public.kid.as_deref() != Some(provider.key_id())
        || public.jkt().ok().as_deref() != Some(provider.key_id())
    {
        return Err(EvidenceSigningError::Algorithm);
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), EvidenceSigningError> {
    if key_id.len() != 43
        || key_id.len() > MAX_KEY_ID_BYTES
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(EvidenceSigningError::KeyId);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;
    use async_trait::async_trait;
    use p256::elliptic_curve::Generate as _;
    use registry_platform_crypto::{LocalJwkSigner, PrivateJwk};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    const KEY_ID: &str = "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo";
    const PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;
    const FIXTURE_PRIVATE_JWK: &str = PRIVATE_JWK;
    const SAME_KID_DIFFERENT_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;
    /// ES384 key material, so a test provider can present a real, valid but
    /// disallowed algorithm rather than a malformed one. Evidence pins ES256
    /// on both wire formats; ES384 is the algorithm most likely to be
    /// mistaken for acceptable later, since it is a real SMART on FHIR
    /// signing algorithm.
    const P384_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-384","d":"Cp2oq8BnIF6oQ2KWV-1yiR7Mf0rFOuDZ5nvS9E_9HGEODI76izZiDEFQ5kfSwCAg","x":"TH-XDvwYtzdc43QDOiBjfdQZTCx1k9Rz5ELDu_2NS8JWcCv8HlfK0T9rYijDIcAY","y":"eLx0gh3VmCC2DeubmC0CdDgno7aEBYEkz5Legyg-2GoLlFohSIop3zKCGSjhg7Ta","alg":"ES384","kid":"did:web:issuer.test#p384-key-1"}"#;

    struct RecoveringSigner {
        delegate: LocalJwkSigner,
        ready: AtomicBool,
        recovery_calls: AtomicUsize,
    }

    #[async_trait]
    impl SigningProvider for RecoveringSigner {
        fn algorithm(&self) -> SigningAlgorithm {
            self.delegate.algorithm()
        }

        fn key_id(&self) -> &str {
            self.delegate.key_id()
        }

        fn public_jwk(&self) -> PublicJwk {
            self.delegate.public_jwk()
        }

        fn readiness(&self) -> KeyReadiness {
            if self.ready.load(Ordering::Acquire) {
                KeyReadiness::Ready
            } else {
                KeyReadiness::NotReady
            }
        }

        async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, ProviderSigningError> {
            if !self.ready.load(Ordering::Acquire) {
                self.recovery_calls.fetch_add(1, Ordering::AcqRel);
                tokio::time::sleep(Duration::from_millis(25)).await;
                let signature = self.delegate.sign(payload).await?;
                self.ready.store(true, Ordering::Release);
                Ok(signature)
            } else {
                self.delegate.sign(payload).await
            }
        }
    }

    async fn signer() -> EvidenceSigner {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("test key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("test signer builds"));
        EvidenceSigner::initialize(provider, KEY_ID)
            .await
            .expect("signer initializes")
    }

    #[tokio::test]
    async fn concurrent_recovery_readiness_probes_do_not_stampede_the_provider() {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("test key parses");
        let provider = Arc::new(RecoveringSigner {
            delegate: LocalJwkSigner::new(private).expect("test signer builds"),
            ready: AtomicBool::new(true),
            recovery_calls: AtomicUsize::new(0),
        });
        let signing_provider: Arc<dyn SigningProvider> = provider.clone();
        let signer = EvidenceSigner::initialize(signing_provider, KEY_ID)
            .await
            .expect("signer initializes");
        provider.ready.store(false, Ordering::Release);

        let (first, concurrent) = tokio::join!(signer.ensure_ready(), signer.ensure_ready());

        assert_eq!(
            [first, concurrent]
                .into_iter()
                .filter(|ready| *ready)
                .count(),
            1
        );
        assert_eq!(provider.recovery_calls.load(Ordering::Acquire), 1);
        assert!(signer.ready());
    }

    async fn fixture_signer() -> EvidenceSigner {
        let private = PrivateJwk::parse(FIXTURE_PRIVATE_JWK).expect("test key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("test signer builds"));
        EvidenceSigner::initialize(provider, KEY_ID)
            .await
            .expect("signer initializes")
    }

    #[tokio::test]
    async fn flattened_jws_has_exact_protected_header_and_valid_signature() {
        let signer = signer().await;
        let evidence = serde_json::json!({"schema": crate::EVIDENCE_SCHEMA_V1});
        let jws = signer.sign_json(&evidence).await.expect("evidence signs");

        let protected_bytes = URL_SAFE_NO_PAD
            .decode(&jws.protected)
            .expect("protected header decodes");
        let protected: serde_json::Value =
            serde_json::from_slice(&protected_bytes).expect("protected header parses");
        assert_eq!(
            protected,
            serde_json::json!({
                "alg": "ES256",
                "kid": KEY_ID,
                "typ": "evidence+jws",
                "cty": "application/evidence+json"
            })
        );

        let signing_input = format!("{}.{}", jws.protected, jws.payload);
        let signature = URL_SAFE_NO_PAD
            .decode(&jws.signature)
            .expect("signature decodes");
        verify(signing_input.as_bytes(), &signature, &signer.public_jwk())
            .expect("signature verifies");
    }

    #[tokio::test]
    async fn configured_key_id_must_match_provider() {
        let private = PrivateJwk::parse(PRIVATE_JWK).expect("test key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("test signer builds"));
        let error = EvidenceSigner::initialize(provider, "different-key")
            .await
            .expect_err("mismatched key id is rejected");
        assert!(matches!(error, EvidenceSigningError::ActiveKeyId));
    }

    #[tokio::test]
    async fn initialize_refuses_a_non_es256_provider_with_the_algorithm_variant() {
        let private = PrivateJwk::parse(P384_PRIVATE_JWK).expect("test ES384 key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("ES384 test signer builds"));
        let key_id = provider.key_id().to_owned();
        let error = EvidenceSigner::initialize(provider, &key_id)
            .await
            .expect_err("an ES384 provider is refused");
        assert!(matches!(error, EvidenceSigningError::Algorithm));
    }

    #[test]
    fn validate_provider_refuses_a_non_es256_provider_with_the_algorithm_variant() {
        let private = PrivateJwk::parse(P384_PRIVATE_JWK).expect("test ES384 key parses");
        let provider = LocalJwkSigner::new(private).expect("ES384 test signer builds");
        let key_id = provider.key_id().to_owned();
        let error = validate_provider(&provider, &key_id).expect_err("ES384 is refused");
        assert!(matches!(error, EvidenceSigningError::Algorithm));
    }

    #[test]
    fn jwks_document_refuses_a_non_es256_published_key_with_the_algorithm_variant() {
        let signer_private = PrivateJwk::parse(PRIVATE_JWK).expect("test key parses");
        let active = LocalJwkSigner::new(signer_private)
            .expect("test signer builds")
            .public_jwk();

        let es384_private = PrivateJwk::parse(P384_PRIVATE_JWK).expect("test ES384 key parses");
        let es384_public = LocalJwkSigner::new(es384_private)
            .expect("ES384 test signer builds")
            .public_jwk();

        let error =
            jwks_document(active, [es384_public]).expect_err("an ES384 published key is refused");
        assert!(matches!(error, EvidenceSigningError::Algorithm));
    }

    #[tokio::test]
    async fn jwks_contains_public_material_only() {
        let signer = signer().await;
        let document = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
        let json = serde_json::to_value(document).expect("JWKS serializes");
        assert_eq!(json["keys"].as_array().map(Vec::len), Some(1));
        assert!(json["keys"][0].get("d").is_none());

        let duplicate_private =
            PrivateJwk::parse(SAME_KID_DIFFERENT_PRIVATE_JWK).expect("rotated test key parses");
        let duplicate = LocalJwkSigner::new(duplicate_private)
            .expect("rotated signer builds")
            .public_jwk();
        assert!(matches!(
            jwks_document(signer.public_jwk(), [duplicate]),
            Err(EvidenceSigningError::PublishedKey)
        ));

        let retired = (0..32).map(|_| generated_public_jwk());
        let boundary = jwks_document(signer.public_jwk(), retired).expect("33 keys are allowed");
        assert_eq!(boundary.keys.len(), 33);

        let too_many = (0..33).map(|_| generated_public_jwk());
        assert!(matches!(
            jwks_document(signer.public_jwk(), too_many),
            Err(EvidenceSigningError::PublishedKey)
        ));
    }

    fn generated_public_jwk() -> PublicJwk {
        let signing_key = p256::ecdsa::SigningKey::generate();
        let point = signing_key.verifying_key().to_sec1_point(false);
        let mut key = PublicJwk {
            pub_key: None,
            kty: "EC".to_owned(),
            kid: None,
            alg: Some("ES256".to_owned()),
            crv: Some("P-256".to_owned()),
            x: point.x().map(|x| URL_SAFE_NO_PAD.encode(x)),
            y: point.y().map(|y| URL_SAFE_NO_PAD.encode(y)),
            n: None,
            e: None,
        };
        key.kid = Some(key.jkt().expect("thumbprint computes"));
        key
    }

    /// The SD-JWT VC fixture is the adopter-facing wire contract, so it must be
    /// reproduced by the production issuance path over every golden payload:
    /// the exact protected header, one root disclosure per unprojected golden
    /// value, sorted unique digests over the encoded disclosure bytes, and a
    /// trailing tilde. Structured field projection has a focused verifier test.
    #[tokio::test]
    async fn sd_jwt_vc_fixture_serialization_and_protected_header_are_exact() {
        let fixture: serde_json::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/sd-jwt-vc-cases.yaml"
        ))
        .expect("SD-JWT VC fixture parses");
        assert_eq!(
            fixture["media_type"].as_str(),
            Some(crate::EVIDENCE_SD_JWT_VC_MEDIA_TYPE)
        );
        let expected_header = fixture["protected_header"]["exact_json"]
            .as_str()
            .expect("fixture header is text");
        let signer = fixture_signer().await;

        for case in fixture["cases"]
            .as_array()
            .expect("fixture cases are an array")
        {
            let relative = case["payload"].as_str().expect("payload path is text");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/fixtures/conformance")
                .join(relative);
            let evidence: crate::model::Evidence =
                serde_json::from_slice(&std::fs::read(path).expect("golden payload reads"))
                    .expect("golden payload is an Evidence document");
            let input = crate::sdjwt_vc::issuance_input(&evidence, None, &BTreeMap::new())
                .expect("golden payload maps");
            let serialized = signer
                .sign_sd_jwt_vc(input)
                .await
                .expect("golden payload serializes");

            let body = serialized
                .strip_suffix('~')
                .expect("the serialization ends with the key-binding terminator");
            let mut segments = body.split('~');
            let jwt = segments.next().expect("issuer-signed JWT segment");
            let disclosures = segments.collect::<Vec<_>>();
            assert_eq!(
                disclosures.len(),
                evidence.supported_values.len(),
                "{} discloses one root value per unprojected supported value",
                case["id"]
            );

            let parts = jwt.split('.').collect::<Vec<_>>();
            assert_eq!(parts.len(), 3, "the JWT is compact JWS serialized");
            assert_eq!(
                URL_SAFE_NO_PAD.decode(parts[0]).expect("header decodes"),
                expected_header.as_bytes()
            );
            let claims: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload decodes"))
                    .expect("payload parses");
            assert_eq!(claims["_sd_alg"], serde_json::json!("sha-256"));

            let digests = claims["_sd"]
                .as_array()
                .expect("_sd is an array")
                .iter()
                .map(|value| value.as_str().expect("digest is text").to_owned())
                .collect::<Vec<_>>();
            let mut sorted = digests.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(digests, sorted, "_sd is sorted and carries no repeat");
            for disclosure in &disclosures {
                let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()));
                assert!(
                    digests.contains(&digest),
                    "a disclosure is absent from _sd in {}",
                    case["id"]
                );
            }

            let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("signature decodes");
            verify(
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &signature,
                &signer.public_jwk(),
            )
            .expect("fixture signature verifies");
        }
    }

    #[tokio::test]
    async fn jws_fixture_payload_bytes_and_protected_header_are_exact() {
        let fixture: serde_json::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/fixtures/conformance/jws-cases.yaml"
        ))
        .expect("JWS fixture parses");
        let expected_header = fixture["protected_header"]["exact_json"]
            .as_str()
            .expect("fixture header is text");
        let signer = fixture_signer().await;
        for case in fixture["cases"]
            .as_array()
            .expect("fixture cases are an array")
        {
            let relative = case["payload"].as_str().expect("payload path is text");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/fixtures/conformance")
                .join(relative);
            let payload = std::fs::read(path).expect("golden payload reads");
            assert_eq!(payload.last(), Some(&b'\n'));
            let jws = signer.sign_bytes(&payload).await.expect("payload signs");
            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(&jws.protected)
                    .expect("header decodes"),
                expected_header.as_bytes()
            );
            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(&jws.payload)
                    .expect("payload decodes"),
                payload
            );
            let signing_input = format!("{}.{}", jws.protected, jws.payload);
            let signature = URL_SAFE_NO_PAD
                .decode(&jws.signature)
                .expect("signature decodes");
            verify(signing_input.as_bytes(), &signature, &signer.public_jwk())
                .expect("fixture signature verifies");
        }
    }

    /// The certificate-backed signing identity: `x5c` in the credential
    /// header and the served key set, checked against the third-party
    /// verifier and Evidence's own pinned verifier.
    mod certificate_identity {
        use super::*;
        use crate::certificate_test_support::{chain_for, pem, pki, TestPki};
        use crate::verifier::{
            trusted_keys_are_usable, verify_sd_jwt_vc, EvidenceVerificationPolicy,
            VerificationError,
        };
        use registry_evidence_presentation::{
            ChannelPolicy, IssuerTrust, KeySource, SessionContext, TrustEntry,
        };
        use registry_platform_x509::TrustAnchors;

        const DAY: i64 = 86_400;
        const ISSUER: &str = "https://evidence.example";
        const NOW: &str = "2026-08-02T12:00:00Z";

        fn now() -> i64 {
            NOW.parse::<chrono::DateTime<chrono::Utc>>()
                .expect("time parses")
                .timestamp()
        }

        fn golden_evidence() -> crate::model::Evidence {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/fixtures/conformance/golden/adult-evidence.json");
            let mut evidence: crate::model::Evidence =
                serde_json::from_slice(&std::fs::read(path).expect("golden payload reads"))
                    .expect("golden payload is an Evidence document");
            ISSUER.clone_into(&mut evidence.provided_by);
            evidence
        }

        fn input() -> SdJwtIssuanceInput {
            crate::sdjwt_vc::issuance_input(&golden_evidence(), None, &BTreeMap::new())
                .expect("golden payload maps")
        }

        fn private() -> PrivateJwk {
            PrivateJwk::parse(PRIVATE_JWK).expect("test key parses")
        }

        fn chain_certifying_the_signer(pki: &TestPki, uri: &str) -> Vec<String> {
            chain_for(pki, &private(), &[uri], now() - DAY, now() + DAY)
        }

        fn parsed(x5c: &[String]) -> X5cChain {
            X5cChain::from_pem(pem(x5c).as_bytes()).expect("chain parses")
        }

        fn header_of(serialized: &str) -> serde_json::Value {
            let encoded = serialized.split('.').next().expect("header segment");
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).expect("header decodes"))
                .expect("header parses")
        }

        fn pinned(signer: &EvidenceSigner, x5c: Option<Vec<String>>) -> crate::model::JwksDocument {
            jwks_document_with_certificate_chain(
                signer.public_jwk(),
                x5c,
                [],
                std::iter::empty::<String>(),
            )
            .expect("JWKS builds")
        }

        fn own_policy() -> EvidenceVerificationPolicy {
            EvidenceVerificationPolicy::from_accepted_transaction(
                &golden_evidence(),
                golden_evidence().request_nonce.as_deref().expect("nonce"),
                48 * 60 * 60,
                NOW.parse().expect("time parses"),
                30,
            )
            .expect("policy is within the contract")
        }

        fn third_party_verdict(
            serialized: &str,
            pki: &TestPki,
        ) -> Result<registry_evidence_presentation::VerifiedCredential, ()> {
            let vct = input().vct;
            let trust = IssuerTrust::new(vec![TrustEntry {
                id: "evidence".to_owned(),
                issuer: ISSUER.to_owned(),
                vct: vec![vct.clone()],
                key_source: KeySource::X5c {
                    anchors: TrustAnchors::from_der_certificates(&[pki.root.der().to_vec()])
                        .expect("anchors"),
                    policy: registry_platform_x509::ChainPolicy::default(),
                },
            }])
            .expect("trust");
            registry_evidence_presentation::verify_sd_jwt_vc(
                serialized,
                &SessionContext {
                    nonce: "unused".to_owned(),
                    client_id: "x509_san_dns:verifier.example".to_owned(),
                    received_at: now(),
                },
                &trust,
                &ChannelPolicy::new(vec![vct], false),
                now(),
            )
            .map_err(|_| ())
        }

        #[tokio::test]
        async fn credentials_carry_x5c_and_a_third_party_verifies_them_to_the_test_root() {
            let pki = pki(now());
            let x5c = chain_certifying_the_signer(&pki, ISSUER);
            let signer = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect("a matching chain binds");

            let serialized = signer.sign_sd_jwt_vc(input()).await.expect("signs");

            assert_eq!(
                header_of(&serialized),
                serde_json::json!({"alg": "ES256", "kid": KEY_ID, "typ": "dc+sd-jwt", "x5c": x5c})
            );
            let verified = third_party_verdict(&serialized, &pki)
                .expect("the root, the chain, and the issuer binding hold");
            assert_eq!(verified.issuer, ISSUER);
        }

        #[tokio::test]
        async fn a_third_party_refuses_an_issuer_the_leaf_does_not_bind() {
            let pki = pki(now());
            let x5c = chain_certifying_the_signer(&pki, "https://other.example");
            let signer = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect("binds");
            let serialized = signer.sign_sd_jwt_vc(input()).await.expect("signs");
            assert!(third_party_verdict(&serialized, &pki).is_err());
        }

        #[tokio::test]
        async fn evidences_own_verifier_accepts_x5c_only_against_the_pinned_leaf() {
            let pki = pki(now());
            let x5c = chain_certifying_the_signer(&pki, ISSUER);
            let signer = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect("binds");
            let serialized = signer.sign_sd_jwt_vc(input()).await.expect("signs");

            let matching = pinned(&signer, signer.certificate_chain());
            assert_eq!(matching.keys[0]["x5c"], serde_json::json!(x5c));
            assert!(trusted_keys_are_usable(&matching).is_ok());
            assert_eq!(
                verify_sd_jwt_vc(serialized.as_bytes(), &matching, &own_policy())
                    .expect("the pinned key carries the header's leaf"),
                golden_evidence()
            );

            let without_chain = pinned(&signer, None);
            assert_eq!(
                verify_sd_jwt_vc(serialized.as_bytes(), &without_chain, &own_policy()),
                Err(VerificationError::ProtectedHeader)
            );

            let other_leaf = chain_certifying_the_signer(&pki, "https://other.example");
            let differing = pinned(&signer, Some(other_leaf));
            assert_eq!(
                verify_sd_jwt_vc(serialized.as_bytes(), &differing, &own_policy()),
                Err(VerificationError::ProtectedHeader)
            );
        }

        #[tokio::test]
        async fn without_an_identity_credentials_and_the_key_set_carry_no_x5c() {
            let signer = signer().await;
            assert_eq!(signer.certificate_chain(), None);

            let serialized = signer.sign_sd_jwt_vc(input()).await.expect("signs");

            assert_eq!(
                URL_SAFE_NO_PAD
                    .decode(serialized.split('.').next().expect("header segment"))
                    .expect("header decodes"),
                br#"{"alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo","typ":"dc+sd-jwt"}"#
            );
            let plain = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
            let unconfigured = pinned(&signer, signer.certificate_chain());
            assert_eq!(plain, unconfigured);
            assert!(plain.keys[0].get("x5c").is_none());
        }

        #[tokio::test]
        async fn only_the_active_key_publishes_a_chain() {
            let pki = pki(now());
            let x5c = chain_certifying_the_signer(&pki, ISSUER);
            let signer = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect("binds");
            let retired = PrivateJwk::parse(SAME_KID_DIFFERENT_PRIVATE_JWK)
                .expect("key parses")
                .public();
            let mut retired = retired;
            retired.kid = Some(retired.jkt().expect("thumbprint"));

            let document = jwks_document_with_certificate_chain(
                signer.public_jwk(),
                signer.certificate_chain(),
                [retired],
                std::iter::empty::<String>(),
            )
            .expect("JWKS builds");

            assert_eq!(document.keys.len(), 2);
            assert_eq!(document.keys[0]["x5c"], serde_json::json!(x5c));
            assert!(document.keys[1].get("x5c").is_none());
        }

        #[tokio::test]
        async fn startup_refuses_a_leaf_that_does_not_certify_the_signing_key() {
            let pki = pki(now());
            let other = PrivateJwk::parse(SAME_KID_DIFFERENT_PRIVATE_JWK).expect("key parses");
            let x5c = chain_for(&pki, &other, &[ISSUER], now() - DAY, now() + DAY);
            let error = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect_err("a leaf for a different key is refused");
            assert!(matches!(error, EvidenceSigningError::CertificateKey));
            assert_eq!(
                error.to_string(),
                "the signing certificate leaf does not certify the active signing key"
            );
        }

        #[tokio::test]
        async fn startup_refuses_a_leaf_that_is_not_valid_now() {
            let pki = pki(now());
            let expired = chain_for(&pki, &private(), &[ISSUER], now() - 3 * DAY, now() - DAY);
            let not_yet = chain_for(&pki, &private(), &[ISSUER], now() + DAY, now() + 3 * DAY);
            for x5c in [expired, not_yet] {
                let error = signer()
                    .await
                    .with_certificate_chain(parsed(&x5c), now())
                    .expect_err("a leaf outside its validity is refused");
                assert!(matches!(error, EvidenceSigningError::CertificateNotValid));
                assert_eq!(
                    error.to_string(),
                    "a certificate in the signing certificate chain is not valid at startup"
                );
            }
        }

        #[tokio::test]
        async fn startup_refuses_a_chain_longer_than_the_chain_policy_allows() {
            let pki = pki(now());
            let mut x5c = chain_certifying_the_signer(&pki, ISSUER);
            x5c.push(base64::engine::general_purpose::STANDARD.encode(pki.root.der()));
            assert_eq!(x5c.len(), maximum_certificate_chain_length());
            assert!(signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .is_ok());

            x5c.push(x5c[1].clone());
            let error = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect_err("an over-long chain is refused");
            assert!(matches!(
                error,
                EvidenceSigningError::CertificateChainTooLong
            ));
            assert_eq!(
                error.to_string(),
                "the signing certificate chain is longer than the chain policy allows"
            );
        }

        fn status_list_claims() -> crate::status::StatusListClaims {
            crate::status::StatusListClaims {
                iss: ISSUER.to_owned(),
                sub: format!("{ISSUER}/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA"),
                iat: now(),
                exp: now() + DAY,
                ttl: 300,
                status_list: crate::status::StatusListClaim {
                    bits: 2,
                    lst: "eNoDAAAAAAE".to_owned(),
                },
            }
        }

        #[tokio::test]
        async fn a_status_list_token_carries_the_credential_kid_and_no_x5c_without_a_chain() {
            let signer = signer().await;
            let token = signer
                .sign_status_list(&status_list_claims())
                .await
                .expect("the list signs");
            assert_eq!(
                header_of(&token),
                serde_json::json!({"alg": "ES256", "kid": KEY_ID, "typ": "statuslist+jwt"})
            );
            let mut segments = token.split('.');
            let (header, payload, signature) = (
                segments.next().unwrap(),
                segments.next().unwrap(),
                segments.next().unwrap(),
            );
            assert!(
                segments.next().is_none(),
                "a compact JWS has three segments"
            );
            let claims: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
            assert_eq!(claims, serde_json::to_value(status_list_claims()).unwrap());
            verify(
                format!("{header}.{payload}").as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
                &signer.public_jwk(),
            )
            .expect("the signature verifies under the credential key");
        }

        #[tokio::test]
        async fn a_status_list_token_carries_the_credential_x5c_when_the_signer_is_certified() {
            let pki = pki(now());
            let x5c = chain_certifying_the_signer(&pki, ISSUER);
            let signer = signer()
                .await
                .with_certificate_chain(parsed(&x5c), now())
                .expect("binds");
            let token = signer
                .sign_status_list(&status_list_claims())
                .await
                .expect("the list signs");
            assert_eq!(
                header_of(&token),
                serde_json::json!({
                    "alg": "ES256",
                    "kid": KEY_ID,
                    "typ": "statuslist+jwt",
                    "x5c": x5c
                })
            );
            let credential = signer.sign_sd_jwt_vc(input()).await.expect("signs");
            assert_eq!(header_of(&credential)["x5c"], header_of(&token)["x5c"]);
            assert_eq!(header_of(&credential)["kid"], header_of(&token)["kid"]);
        }
    }
}
