use super::*;
use crate::{
    ActorKind, JwksFetcher, JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig,
    DEFAULT_DOC_BYTES,
};
use axum::{routing::get, Json, Router};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use registry_platform_authcommon::FailedCheck;
use registry_platform_httputil::FetchUrlPolicy;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::TcpListener;

const ISSUER_A: &str = "https://a.example.org";
const ISSUER_B: &str = "https://b.example.org";
const SECRET_A: &[u8] = b"secret-a-secret-a-secret-a-secret-a";
const SECRET_B: &[u8] = b"secret-b-secret-b-secret-b-secret-b";

async fn serve_jwks(kid: &str, secret: &[u8]) -> String {
    let document = json!({"keys": [{
        "kty": "oct", "kid": kid, "alg": "HS256",
        "k": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, secret),
    }]});
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let app = Router::new().route(
        "/jwks",
        get(move || {
            let document = document.clone();
            async move { Json(document) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{address}/jwks")
}

fn fetcher_config() -> JwksFetcherConfig {
    JwksFetcherConfig {
        cache_ttl: Duration::from_secs(3600),
        negative_cache_ttl: Duration::from_secs(3600),
        refresh_cooldown: Duration::from_secs(3600),
        max_doc_bytes: DEFAULT_DOC_BYTES,
        request_timeout: Duration::from_secs(1),
        outage_tolerance: Duration::from_secs(3600),
    }
}

async fn verifier(
    issuer: &str,
    kid: &str,
    secret: &[u8],
    typ: &str,
    clients: Vec<String>,
) -> TokenVerifier {
    let uri = serve_jwks(kid, secret).await;
    let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        uri,
        fetcher_config(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let config = TokenVerifierConfig::access_token_profile(
        issuer,
        vec!["registry-api".to_owned()],
        vec![Algorithm::HS256],
        crate::access_token_typ_set(typ),
    )
    .with_allowed_clients(clients);
    TokenVerifier::new(config, fetcher)
}

fn sign(kid: &str, secret: &[u8], typ: Option<&str>, claims: Value) -> String {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(kid.to_owned());
    header.typ = typ.map(ToOwned::to_owned);
    encode(&header, &claims, &EncodingKey::from_secret(secret)).expect("sign")
}

fn claims(issuer: &str, extra: Value) -> Value {
    let mut base = json!({
        "iss": issuer, "aud": "registry-api", "sub": "user-1", "client_id": "case-portal",
        "exp": 4_102_444_800_i64, "iat": 1_700_000_000_i64, "scope": "records.read",
    });
    for (key, value) in extra.as_object().expect("object") {
        if value.is_null() {
            base.as_object_mut().unwrap().remove(key);
        } else {
            base[key] = value.clone();
        }
    }
    base
}

fn issuers(entries: Vec<IssuerEntry>) -> Result<IssuerSet, IssuerSetError> {
    IssuerSet::new(entries, ClaimNames::default())
}

async fn set_of_two() -> IssuerSet {
    issuers(vec![
        IssuerEntry::new(
            "staff",
            verifier(
                ISSUER_A,
                "a-key",
                SECRET_A,
                "at+jwt",
                vec!["case-portal".into()],
            )
            .await,
            DeclaredKinds::None,
        ),
        IssuerEntry::new(
            "partners",
            verifier(
                ISSUER_B,
                "b-key",
                SECRET_B,
                "at+jwt",
                vec!["partner-batch".into()],
            )
            .await,
            DeclaredKinds::None,
        ),
    ])
    .expect("a set of two distinct issuers")
}

#[tokio::test]
async fn an_empty_set_is_refused_at_construction() {
    assert!(matches!(issuers(Vec::new()), Err(IssuerSetError::Empty)));
}

#[tokio::test]
async fn two_entries_with_one_issuer_are_refused_at_construction() {
    let first = verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await;
    let second = verifier(ISSUER_A, "b-key", SECRET_B, "at+jwt", vec![]).await;
    let refused = issuers(vec![
        IssuerEntry::new("staff", first, DeclaredKinds::None),
        IssuerEntry::new("partners", second, DeclaredKinds::None),
    ]);
    match refused {
        Err(IssuerSetError::DuplicateIss { first, second }) => {
            assert_eq!((first.as_str(), second.as_str()), ("staff", "partners"));
        }
        other => panic!("expected a duplicate issuer, got {other:?}"),
    }
}

#[tokio::test]
async fn a_token_is_verified_by_the_entry_its_issuer_names() {
    let set = set_of_two().await;
    let a = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    let verified = set.verify(&a).await.expect("entry A verifies A");
    assert_eq!(&*verified.issuer_id, "staff");
    assert_eq!(verified.token.scopes, ["records.read"]);
    let b = sign(
        "b-key",
        SECRET_B,
        Some("at+jwt"),
        claims(ISSUER_B, json!({"client_id": "partner-batch"})),
    );
    let verified = set.verify(&b).await.expect("entry B verifies B");
    assert_eq!(&*verified.issuer_id, "partners");
}

#[tokio::test]
async fn an_issuer_no_entry_names_is_refused_as_a_token_issuer_failure() {
    let set = set_of_two().await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims("https://stranger.example.org", json!({})),
    );
    let refused = set.verify(&token).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::IssuerNotConfigured));
    assert_eq!(refused.failed_check(), FailedCheck::TokenIssuer);
}

#[tokio::test]
async fn a_token_without_an_issuer_or_not_a_token_is_refused_without_reaching_a_verifier() {
    let set = set_of_two().await;
    let no_issuer = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"iss": null})),
    );
    assert!(matches!(
        set.verify(&no_issuer).await.unwrap_err().error,
        OidcError::IssuerNotConfigured
    ));
    let refused = set.verify("not-a-token").await.unwrap_err();
    assert!(
        matches!(refused.error, OidcError::MalformedToken),
        "{refused:?}"
    );
    assert_eq!(refused.failed_check(), FailedCheck::CredentialMalformed);
}

fn segment(value: &Value) -> String {
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        serde_json::to_vec(value).unwrap(),
    )
}

#[tokio::test]
async fn a_credential_that_is_not_a_signed_token_is_refused_as_malformed() {
    let set = set_of_two().await;
    let header = segment(&json!({"alg": "HS256", "typ": "at+jwt", "kid": "a-key"}));
    let payload = segment(&json!({"iss": ISSUER_A}));
    let array = segment(&json!([ISSUER_A]));
    let not_json = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        b"not json",
    );
    for credential in [
        "sb_publishable_synthetic".to_owned(),
        format!("{header}.{payload}"),
        format!("{header}.{payload}.sig.extra"),
        format!("not-base64!.{payload}.sig"),
        format!("{payload}.{payload}.sig"),
        format!("{header}.{not_json}.sig"),
        format!("{header}.{array}.sig"),
    ] {
        let refused = set.verify(&credential).await.unwrap_err();
        assert!(
            matches!(refused.error, OidcError::MalformedToken),
            "{credential}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_wrongly_typed_claim_is_not_read_as_an_unknown_issuer() {
    let set = set_of_two().await;
    let bad_time = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"exp": "tomorrow"})),
    );
    let refused = set.verify(&bad_time).await.unwrap_err();
    assert!(
        matches!(refused.error, OidcError::InvalidTimeClaims),
        "{refused:?}"
    );
    let bad_audience = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"aud": 7})),
    );
    let refused = set.verify(&bad_audience).await.unwrap_err();
    assert_ne!(
        refused.failed_check(),
        FailedCheck::TokenIssuer,
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_unknown_or_unreadable_issuer_is_refused_before_any_key_work() {
    let set = set_of_two().await;
    for extra in [
        json!({"iss": "https://stranger.example.org", "aud": 7}),
        json!({"iss": 7}),
        json!({"iss": ""}),
    ] {
        // The kid names no key of any entry: reaching a verifier would refuse it
        // at the key check instead.
        let token = sign(
            "no-such-key",
            SECRET_A,
            Some("at+jwt"),
            claims(ISSUER_A, extra),
        );
        let refused = set.verify(&token).await.unwrap_err();
        assert!(
            matches!(refused.error, OidcError::IssuerNotConfigured),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_token_signed_with_b_s_key_that_names_a_is_refused_by_a() {
    let set = set_of_two().await;
    let other_key = sign(
        "b-key",
        SECRET_B,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    let refused = set.verify(&other_key).await.unwrap_err();
    assert_eq!(refused.failed_check(), FailedCheck::TokenKey);
    let same_kid = sign(
        "a-key",
        SECRET_B,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    let refused = set.verify(&same_kid).await.unwrap_err();
    assert_eq!(refused.failed_check(), FailedCheck::TokenSignature);
}

#[tokio::test]
async fn an_entry_never_admits_another_entry_s_client() {
    let set = set_of_two().await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"client_id": "partner-batch"})),
    );
    let refused = set.verify(&token).await.unwrap_err();
    assert_eq!(refused.failed_check(), FailedCheck::TokenClient);
}

#[tokio::test]
async fn an_empty_azp_or_client_id_claim_is_refused_on_an_unrestricted_issuer() {
    let set = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::None,
    )])
    .unwrap();
    for (name, extra) in [
        ("empty client_id", json!({"client_id": ""})),
        ("empty azp", json!({"azp": ""})),
        (
            "empty azp beside valid client_id",
            json!({"azp": "", "client_id": "case-portal"}),
        ),
    ] {
        let token = sign("a-key", SECRET_A, Some("at+jwt"), claims(ISSUER_A, extra));
        let refused = set.verify(&token).await.unwrap_err();
        assert!(
            matches!(refused.error, OidcError::ClientNotAllowed),
            "{name}: {refused:?}"
        );
        assert_eq!(refused.failed_check(), FailedCheck::TokenClient, "{name}");
    }
}

#[tokio::test]
async fn the_default_type_admits_only_a_token_typed_at_jwt() {
    let verifier = verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await;
    for typ in ["at+jwt", "application/at+jwt"] {
        let token = sign("a-key", SECRET_A, Some(typ), claims(ISSUER_A, json!({})));
        verifier.verify(&token).await.expect(typ);
    }
    for typ in [Some("JWT"), Some("ID"), None] {
        let token = sign("a-key", SECRET_A, typ, claims(ISSUER_A, json!({})));
        let refused = verifier.verify(&token).await.unwrap_err();
        assert_eq!(refused.failed_check(), FailedCheck::TokenType, "{typ:?}");
    }
}

#[tokio::test]
async fn the_default_type_leaves_a_typed_token_with_an_id_claim_to_its_other_checks() {
    let verifier = verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"nonce": "n"})),
    );
    verifier
        .verify(&token)
        .await
        .expect("the type is the check here");
}

#[tokio::test]
async fn under_jwt_each_id_token_marker_is_refused_as_a_token_type_failure() {
    let verifier = verifier(ISSUER_A, "a-key", SECRET_A, "JWT", vec![]).await;
    let plain = sign("a-key", SECRET_A, Some("JWT"), claims(ISSUER_A, json!({})));
    verifier.verify(&plain).await.expect("a plain access token");
    for (name, extra) in [
        ("nonce", json!({"nonce": "n"})),
        ("at_hash", json!({"at_hash": "h"})),
        ("c_hash", json!({"c_hash": "h"})),
        ("s_hash", json!({"s_hash": "h"})),
        ("typ ID", json!({"typ": "ID"})),
        ("typ id", json!({"typ": "id"})),
    ] {
        let token = sign("a-key", SECRET_A, Some("JWT"), claims(ISSUER_A, extra));
        let refused = verifier.verify(&token).await.unwrap_err();
        assert!(
            matches!(refused, OidcError::IdTokenPresented),
            "{name}: {refused:?}"
        );
        assert_eq!(refused.failed_check(), FailedCheck::TokenType, "{name}");
    }
}

#[tokio::test]
async fn a_typ_claim_other_than_id_is_not_a_marker() {
    let verifier = verifier(ISSUER_A, "a-key", SECRET_A, "JWT", vec![]).await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("JWT"),
        claims(ISSUER_A, json!({"typ": "access"})),
    );
    verifier
        .verify(&token)
        .await
        .expect("not an ID token marker");
}

#[tokio::test]
async fn the_marker_refusal_is_on_exactly_when_the_type_set_holds_jwt() {
    let config = |typ: &str| {
        TokenVerifierConfig::access_token_profile(
            ISSUER_A,
            vec!["registry-api".to_owned()],
            vec![Algorithm::HS256],
            crate::access_token_typ_set(typ),
        )
    };
    assert!(config("JWT").refuses_id_token_markers());
    assert!(config("jwt").refuses_id_token_markers());
    assert!(!config("at+jwt").refuses_id_token_markers());
    assert!(!config("application/at+jwt").refuses_id_token_markers());
}

#[tokio::test]
async fn a_declared_kind_applies_and_a_contradicting_claim_is_refused() {
    let declared = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(
            ISSUER_A,
            "a-key",
            SECRET_A,
            "at+jwt",
            vec!["case-portal".into()],
        )
        .await,
        DeclaredKinds::Clients(
            [("case-portal".to_owned(), ActorKind::Human)]
                .into_iter()
                .collect(),
        ),
    )])
    .unwrap();
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    let verified = declared.verify(&token).await.unwrap();
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Human));
    let contradicting = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"registry_actor_kind": "service"})),
    );
    let refused = declared.verify(&contradicting).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::ActorKindConflict));
    assert_eq!(refused.failed_check(), FailedCheck::ActorKind);
}

#[tokio::test]
async fn an_identity_only_token_is_refused_unless_the_client_s_kind_is_declared() {
    let bare = |kid: &str, secret: &[u8]| {
        sign(
            kid,
            secret,
            Some("at+jwt"),
            claims(ISSUER_A, json!({"scope": null})),
        )
    };
    let undeclared = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::None,
    )])
    .unwrap();
    let refused = undeclared
        .verify(&bare("a-key", SECRET_A))
        .await
        .unwrap_err();
    assert!(matches!(refused.error, OidcError::IdentityOnly));
    assert_eq!(refused.failed_check(), FailedCheck::ActorKind);

    let declared = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::Issuer(ActorKind::Human),
    )])
    .unwrap();
    let verified = declared.verify(&bare("a-key", SECRET_A)).await.unwrap();
    assert!(verified.token.scopes.is_empty());
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Human));
}

#[tokio::test]
async fn a_claimed_kind_or_openid_connect_scopes_alone_do_not_admit_a_token() {
    let undeclared = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::None,
    )])
    .unwrap();
    let declared = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::Issuer(ActorKind::Service),
    )])
    .unwrap();
    for extra in [
        json!({"scope": null, "registry_actor_kind": "service"}),
        json!({"scope": "openid email profile"}),
        json!({"scope": "openid offline_access", "registry_actor_kind": "service"}),
    ] {
        let token = sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            claims(ISSUER_A, extra.clone()),
        );
        let refused = undeclared.verify(&token).await.unwrap_err();
        assert!(
            matches!(refused.error, OidcError::IdentityOnly),
            "{extra}: {refused:?}"
        );
        let verified = declared.verify(&token).await.expect("declared");
        assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Service));
    }
}

async fn unrestricted_with_one_declared_client() -> IssuerSet {
    issuers(vec![IssuerEntry::new(
        "wallets",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::Clients(
            [("wallet-portal".to_owned(), ActorKind::Human)]
                .into_iter()
                .collect(),
        ),
    )])
    .unwrap()
}

#[tokio::test]
async fn under_unrestricted_clients_the_kind_declared_for_azp_admits_a_token_with_no_scope() {
    let set = unrestricted_with_one_declared_client().await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"scope": null, "client_id": null, "azp": "wallet-portal"}),
        ),
    );
    let verified = set.verify(&token).await.expect("declared client");
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Human));
    let undeclared = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"scope": null, "client_id": null, "azp": "other-portal"}),
        ),
    );
    let refused = set.verify(&undeclared).await.unwrap_err();
    assert!(
        matches!(refused.error, OidcError::IdentityOnly),
        "{refused:?}"
    );
}

#[tokio::test]
async fn under_unrestricted_clients_client_id_names_the_client_when_azp_is_absent() {
    let set = unrestricted_with_one_declared_client().await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"scope": null, "client_id": "wallet-portal"}),
        ),
    );
    let verified = set
        .verify(&token)
        .await
        .expect("client_id names a declared client");
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Human));
}

#[tokio::test]
async fn under_unrestricted_clients_azp_names_the_client_before_client_id() {
    let set = unrestricted_with_one_declared_client().await;
    let azp_declared = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"scope": null, "azp": "wallet-portal", "client_id": "other-portal"}),
        ),
    );
    let verified = set.verify(&azp_declared).await.expect("azp wins");
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Human));
    let azp_undeclared = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"scope": null, "azp": "other-portal", "client_id": "wallet-portal"}),
        ),
    );
    let refused = set.verify(&azp_undeclared).await.unwrap_err();
    assert!(
        matches!(refused.error, OidcError::IdentityOnly),
        "{refused:?}"
    );
}

#[tokio::test]
async fn two_entries_whose_issuers_differ_only_in_form_are_refused_at_construction() {
    for (first, second) in [
        ("https://a.example.org", "https://a.example.org/"),
        ("https://a.example.org/realm", "https://A.Example.org/realm"),
    ] {
        let refused = issuers(vec![
            IssuerEntry::new(
                "staff",
                verifier(first, "a-key", SECRET_A, "at+jwt", vec![]).await,
                DeclaredKinds::None,
            ),
            IssuerEntry::new(
                "partners",
                verifier(second, "b-key", SECRET_B, "at+jwt", vec![]).await,
                DeclaredKinds::None,
            ),
        ]);
        assert!(
            matches!(refused, Err(IssuerSetError::DuplicateIss { .. })),
            "{first} and {second}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_token_with_a_scope_and_no_kind_is_unspecified_and_admitted() {
    let set = set_of_two().await;
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    let verified = set.verify(&token).await.unwrap();
    assert_eq!(verified.kind, CallerKind::Unspecified);
}

#[tokio::test]
async fn entries_are_listed_with_their_ids() {
    let set = set_of_two().await;
    let ids: Vec<&str> = set.entries().map(|entry| &*entry.id).collect();
    assert_eq!(ids, ["staff", "partners"]);
}

#[tokio::test]
async fn an_unreadable_kind_claim_is_refused_as_malformed_even_under_a_declaration() {
    for declared in [DeclaredKinds::None, DeclaredKinds::Issuer(ActorKind::Human)] {
        let set = issuers(vec![IssuerEntry::new(
            "staff",
            verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
            declared.clone(),
        )])
        .unwrap();
        for malformed in [json!("robot"), json!(7)] {
            let token = sign(
                "a-key",
                SECRET_A,
                Some("at+jwt"),
                claims(ISSUER_A, json!({"registry_actor_kind": malformed})),
            );
            let refused = set.verify(&token).await.unwrap_err();
            assert!(
                matches!(refused.error, OidcError::ActorKindMalformed),
                "{declared:?} {malformed}: {refused:?}"
            );
            assert_eq!(refused.failed_check(), FailedCheck::ActorKind);
        }
    }
}

#[tokio::test]
async fn invalid_claim_names_are_refused_when_the_set_is_built() {
    let names = ClaimNames {
        actor_kind: String::new(),
        ..ClaimNames::default()
    };
    let refused = IssuerSet::new(
        vec![IssuerEntry::new(
            "staff",
            verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
            DeclaredKinds::None,
        )],
        names,
    );
    assert!(
        matches!(refused, Err(IssuerSetError::InvalidClaimNames)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_kind_claim_is_read_with_the_set_s_claim_names() {
    let names = ClaimNames {
        actor_kind: "kind".to_owned(),
        ..ClaimNames::default()
    };
    let set = IssuerSet::new(
        vec![IssuerEntry::new(
            "staff",
            verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
            DeclaredKinds::None,
        )],
        names,
    )
    .unwrap();
    let token = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"kind": "agent"})),
    );
    let verified = set.verify(&token).await.unwrap();
    assert_eq!(verified.kind, CallerKind::Claimed(ActorKind::Agent));
}

#[tokio::test]
async fn a_wrong_audience_or_expired_token_carries_the_remedy_that_names_its_claim() {
    let set = issuers(vec![IssuerEntry::new(
        "staff",
        verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
        DeclaredKinds::None,
    )])
    .unwrap();
    let other_audience = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"aud": "another-service"})),
    );
    let refused = set.verify(&other_audience).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::AudienceMismatch));
    let remedy = refused.remedy.expect("a wrong audience names its fix");
    assert!(
        remedy.contains("aud") && remedy.contains("audience"),
        "{remedy}"
    );
    assert!(!remedy.contains("another-service") && !remedy.contains("registry-api"));

    let expired = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"exp": 1_700_000_100_i64})),
    );
    let refused = set.verify(&expired).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::TokenExpired));
    let remedy = refused.remedy.expect("an expired token names its fix");
    assert!(remedy.contains("exp"), "{remedy}");
}

#[tokio::test]
async fn a_refusal_carries_the_remedy_for_the_entry_that_refused() {
    let set = issuers(vec![
        IssuerEntry::new(
            "staff",
            verifier(ISSUER_A, "a-key", SECRET_A, "at+jwt", vec![]).await,
            DeclaredKinds::None,
        ),
        IssuerEntry::new(
            "partners",
            verifier(ISSUER_B, "b-key", SECRET_B, "JWT", vec![]).await,
            DeclaredKinds::None,
        ),
    ])
    .unwrap();
    let typed_jwt = sign("a-key", SECRET_A, Some("JWT"), claims(ISSUER_A, json!({})));
    let refused = set.verify(&typed_jwt).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::TokenTypeNotAllowed));
    assert_eq!(
        refused.remedy,
        OidcError::TokenTypeNotAllowed.remedy(false),
        "an at+jwt entry"
    );
    let typed_at_jwt = sign(
        "b-key",
        SECRET_B,
        Some("at+jwt"),
        claims(ISSUER_B, json!({})),
    );
    let refused = set.verify(&typed_at_jwt).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::TokenTypeNotAllowed));
    assert_eq!(
        refused.remedy,
        OidcError::TokenTypeNotAllowed.remedy(true),
        "a JWT entry"
    );
    let id_token = sign(
        "b-key",
        SECRET_B,
        Some("JWT"),
        claims(ISSUER_B, json!({"nonce": "n"})),
    );
    let refused = set.verify(&id_token).await.unwrap_err();
    assert!(matches!(refused.error, OidcError::IdTokenPresented));
    assert_eq!(refused.remedy, OidcError::IdTokenPresented.remedy(true));
    let stranger = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims("https://stranger.example.org", json!({})),
    );
    let refused = set.verify(&stranger).await.unwrap_err();
    assert!(refused
        .remedy
        .is_some_and(|remedy| remedy.contains("issuers")));
    let refused = set.verify("not-a-token").await.unwrap_err();
    assert_eq!(refused.remedy, None);
}

/// A product that serves delegated tokens names them with a predicate. The
/// trusted agent is the caller, so a token the predicate accepts is an agent
/// whatever kind it copies from the person or its entry declares.
async fn delegating_entry(declared: DeclaredKinds) -> IssuerSet {
    issuers(vec![IssuerEntry::new(
        "staff",
        verifier(
            ISSUER_A,
            "a-key",
            SECRET_A,
            "at+jwt",
            vec!["assistant".into()],
        )
        .await,
        declared,
    )])
    .unwrap()
}

fn delegated_token(extra: Value) -> String {
    let mut claims = claims(
        ISSUER_A,
        json!({"client_id": "assistant", "act": {"sub": "assistant-actor"}}),
    );
    for (key, value) in extra.as_object().expect("object") {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(key);
        } else {
            claims[key] = value.clone();
        }
    }
    sign("a-key", SECRET_A, Some("at+jwt"), claims)
}

fn names_its_actor(token: &VerifiedToken) -> bool {
    token.claims.extra.get("act").is_some()
}

#[tokio::test]
async fn a_delegated_token_is_an_agent_whatever_kind_its_entry_declares_or_it_copies() {
    for declared in [
        DeclaredKinds::None,
        DeclaredKinds::Issuer(ActorKind::Human),
        DeclaredKinds::Issuer(ActorKind::Service),
        DeclaredKinds::Clients(
            [("assistant".to_owned(), ActorKind::Agent)]
                .into_iter()
                .collect(),
        ),
    ] {
        let set = delegating_entry(declared.clone()).await;
        for copied in [json!("human"), json!("service"), Value::Null] {
            let token = delegated_token(json!({"registry_actor_kind": copied}));
            let verified = set
                .verify_with_delegation(&token, &names_its_actor)
                .await
                .unwrap_or_else(|refused| panic!("{declared:?} {copied}: {refused:?}"));
            assert_eq!(
                verified.kind,
                CallerKind::Declared(ActorKind::Agent),
                "{declared:?} {copied}"
            );
        }
    }
}

#[tokio::test]
async fn a_delegated_token_with_no_scope_is_not_identity_only() {
    let set = delegating_entry(DeclaredKinds::None).await;
    for scope in [Value::Null, json!("openid profile email")] {
        let token = delegated_token(json!({"scope": scope}));
        let verified = set
            .verify_with_delegation(&token, &names_its_actor)
            .await
            .unwrap_or_else(|refused| panic!("{scope}: {refused:?}"));
        assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Agent));
    }
}

/// A token carrying `act` is refused by [`IssuerSet::verify`] by default,
/// even when its signature, issuer, audience, client and kind are valid.
#[tokio::test]
async fn verify_refuses_a_token_carrying_act() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let token = delegated_token(json!({"registry_actor_kind": "human"}));
    let refused = set
        .verify(&token)
        .await
        .expect_err("verify refuses a delegated token carrying act");
    assert!(
        matches!(refused.error, OidcError::DelegationNotAccepted),
        "{:?}",
        refused.error
    );
    assert_eq!(refused.failed_check(), FailedCheck::Delegation);
    assert!(refused.remedy.is_some());
}

/// A token carrying `may_act` is refused by [`IssuerSet::verify`] and by
/// [`IssuerSet::verify_with_delegation`] alike.
#[tokio::test]
async fn verify_refuses_a_token_carrying_may_act() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let token = delegated_token(json!({
        "act": null,
        "may_act": {"sub": "assistant-actor"},
        "registry_actor_kind": "human",
    }));
    for refused in [
        set.verify(&token)
            .await
            .expect_err("verify refuses may_act"),
        set.verify_with_delegation(&token, &|_| true)
            .await
            .expect_err("verify_with_delegation refuses may_act"),
    ] {
        assert!(
            matches!(refused.error, OidcError::DelegationNotAccepted),
            "{:?}",
            refused.error
        );
        assert_eq!(refused.failed_check(), FailedCheck::Delegation);
    }
}

/// [`IssuerSet::verify_with_delegation`] refuses a token carrying `act` when
/// the product's delegation predicate rejects it.
#[tokio::test]
async fn verify_with_delegation_refuses_act_the_predicate_rejects() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let token = delegated_token(json!({"registry_actor_kind": "human"}));
    let refused = set
        .verify_with_delegation(&token, &|_| false)
        .await
        .expect_err("a rejected act token is refused");
    assert!(
        matches!(refused.error, OidcError::DelegationNotAccepted),
        "{:?}",
        refused.error
    );
    assert_eq!(refused.failed_check(), FailedCheck::Delegation);
}

/// [`IssuerSet::verify_with_delegation`] admits a token carrying `act` when
/// the product's delegation predicate accepts it, settling it as a declared
/// agent regardless of any copied `registry_actor_kind`.
#[tokio::test]
async fn verify_with_delegation_admits_act_the_predicate_accepts() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let token = delegated_token(json!({"registry_actor_kind": "human"}));
    let verified = set
        .verify_with_delegation(&token, &|verified| {
            verified
                .claims
                .extra
                .get("act")
                .and_then(|act| act.get("sub"))
                .and_then(Value::as_str)
                == Some("assistant-actor")
        })
        .await
        .expect("an accepted act token is admitted");
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Agent));
}

/// A nested `act` claim is always refused, under [`IssuerSet::verify`] and
/// under [`IssuerSet::verify_with_delegation`] even when the predicate would
/// accept any token.
#[tokio::test]
async fn nested_act_is_refused_by_default() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let nested = delegated_token(json!({
        "act": {"sub": "assistant-actor", "act": {"sub": "second-actor"}},
        "registry_actor_kind": "human",
    }));
    let plain = set
        .verify(&nested)
        .await
        .expect_err("verify refuses nested act");
    assert!(
        matches!(plain.error, OidcError::DelegationNotAccepted),
        "{:?}",
        plain.error
    );
    assert_eq!(plain.failed_check(), FailedCheck::Delegation);

    let with_predicate = set
        .verify_with_delegation(&nested, &|_| {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        })
        .await
        .expect_err("verify_with_delegation refuses nested act before asking the predicate");
    assert!(
        matches!(with_predicate.error, OidcError::DelegationNotAccepted),
        "{:?}",
        with_predicate.error
    );
    assert_eq!(with_predicate.failed_check(), FailedCheck::Delegation);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// A token without `act` settles identically under [`IssuerSet::verify`] and
/// [`IssuerSet::verify_with_delegation`], and a token carrying `act` that the
/// predicate rejects is refused with [`OidcError::DelegationNotAccepted`],
/// matching [`IssuerSet::verify`]'s default refusal.
#[tokio::test]
async fn a_token_the_predicate_rejects_settles_exactly_as_verify_does() {
    let direct_cases = [
        // A contradicting claim against a declared kind.
        (
            DeclaredKinds::Issuer(ActorKind::Service),
            delegated_token(json!({"act": null, "registry_actor_kind": "human"})),
        ),
        // No scope and no declared kind: identity only.
        (
            DeclaredKinds::None,
            delegated_token(json!({"act": null, "scope": null})),
        ),
        // A claimed kind does not lift identity only.
        (
            DeclaredKinds::None,
            delegated_token(json!({"act": null, "scope": null, "registry_actor_kind": "agent"})),
        ),
        // An unreadable kind claim.
        (
            DeclaredKinds::None,
            delegated_token(json!({"act": null, "registry_actor_kind": "robot"})),
        ),
        // Admitted: a claimed kind, a declared kind, no kind.
        (
            DeclaredKinds::None,
            delegated_token(json!({"act": null, "registry_actor_kind": "human"})),
        ),
        (
            DeclaredKinds::Issuer(ActorKind::Service),
            delegated_token(json!({"act": null})),
        ),
        (DeclaredKinds::None, delegated_token(json!({"act": null}))),
    ];
    let mut refused = 0;
    for (declared, token) in direct_cases {
        let set = delegating_entry(declared.clone()).await;
        let plain = set.verify(&token).await;
        let rejected = set
            .verify_with_delegation(&token, &|_: &VerifiedToken| false)
            .await;
        match (&plain, &rejected) {
            (Ok(plain), Ok(rejected)) => assert_eq!(plain.kind, rejected.kind, "{declared:?}"),
            (Err(plain), Err(rejected)) => {
                refused += 1;
                assert_eq!(
                    format!("{:?}", plain.error),
                    format!("{:?}", rejected.error),
                    "{declared:?}"
                );
                assert_eq!(plain.remedy, rejected.remedy, "{declared:?}");
            }
            _ => {
                panic!("{declared:?}: verify gave {plain:?}, the rejecting predicate {rejected:?}")
            }
        }
    }
    assert_eq!(
        refused, 4,
        "the contradicting, identity-only and unreadable direct cases"
    );

    // Every token carrying `act` that the predicate rejects is refused with
    // DelegationNotAccepted, matching verify's default refusal.
    for declared in [
        DeclaredKinds::None,
        DeclaredKinds::Issuer(ActorKind::Service),
    ] {
        let set = delegating_entry(declared.clone()).await;
        let token = delegated_token(json!({"registry_actor_kind": "human"}));
        let plain = set.verify(&token).await.expect_err("verify refuses act");
        let rejected = set
            .verify_with_delegation(&token, &|_: &VerifiedToken| false)
            .await
            .expect_err("rejecting predicate refuses act");
        assert!(matches!(plain.error, OidcError::DelegationNotAccepted));
        assert!(matches!(rejected.error, OidcError::DelegationNotAccepted));
        assert_eq!(plain.remedy, rejected.remedy, "{declared:?}");
    }
}

/// The predicate is asked only about a token its entry verified, so a
/// product's delegation rule never reads an unverified claim.
#[tokio::test]
async fn the_predicate_never_sees_a_token_its_entry_did_not_verify() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let counting = |token: &VerifiedToken| {
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        names_its_actor(token)
    };
    let delegated = |extra: Value| {
        let mut claims = claims(
            ISSUER_A,
            json!({"client_id": "assistant", "act": {"sub": "assistant-actor"}}),
        );
        for (key, value) in extra.as_object().expect("object") {
            claims[key] = value.clone();
        }
        claims
    };
    let unverified = [
        // Signed with another key under the entry's key id.
        sign("a-key", SECRET_B, Some("at+jwt"), delegated(json!({}))),
        // An issuer no entry names.
        sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            delegated(json!({"iss": "https://unknown.example.org"})),
        ),
        // A type the entry does not admit.
        sign("a-key", SECRET_A, Some("JWT"), delegated(json!({}))),
        // Expired.
        sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            delegated(json!({"exp": 1_700_000_100_i64})),
        ),
        // Another audience.
        sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            delegated(json!({"aud": "another-api"})),
        ),
        // A client the entry does not list.
        sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            delegated(json!({"client_id": "case-portal"})),
        ),
    ];
    for token in &unverified {
        set.verify_with_delegation(token, &counting)
            .await
            .expect_err("the entry refuses it");
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    let verified = set
        .verify_with_delegation(&delegated_token(json!({})), &counting)
        .await
        .expect("a delegated token its entry verified");
    assert_eq!(verified.kind, CallerKind::Declared(ActorKind::Agent));
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_delegated_token_with_an_unreadable_kind_claim_is_refused_as_malformed() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let token = delegated_token(json!({"registry_actor_kind": "robot"}));
    let refused = set
        .verify_with_delegation(&token, &names_its_actor)
        .await
        .unwrap_err();
    assert!(matches!(refused.error, OidcError::ActorKindMalformed));
}

#[tokio::test]
async fn peer_policy_controls_development_marked_tokens_across_entries_and_exchanges() {
    use crate::{ASSERTION_ISSUER_CLAIM, DEVELOPMENT_ASSERTION_CODE, POSTURE_CLAIM};
    use std::collections::BTreeMap;

    const ASSERTION_AUTHORITY: &str = "https://idp.example.org";

    async fn two_entries_with_assertion_issuer() -> IssuerSet {
        let uri_a = serve_jwks("a-key", SECRET_A).await;
        let fetcher_a = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            uri_a,
            fetcher_config(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let config_a = TokenVerifierConfig::access_token_profile(
            ISSUER_A,
            vec!["registry-api".to_owned()],
            vec![Algorithm::HS256],
            crate::access_token_typ_set("at+jwt"),
        )
        .with_allowed_clients(vec!["case-portal".to_owned(), "assistant".to_owned()])
        .with_assertion_issuers(BTreeMap::from([(
            "case-portal".to_owned(),
            vec![ASSERTION_AUTHORITY.to_owned()],
        )]));
        let entry_a = IssuerEntry::new(
            "a",
            TokenVerifier::new(config_a, fetcher_a),
            DeclaredKinds::None,
        );
        let entry_b = IssuerEntry::new(
            "b",
            verifier(
                ISSUER_B,
                "b-key",
                SECRET_B,
                "at+jwt",
                vec!["partner-app".to_owned()],
            )
            .await,
            DeclaredKinds::None,
        );
        IssuerSet::new(vec![entry_a, entry_b], ClaimNames::default()).expect("two entries")
    }

    let unmarked_a = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({"client_id": "case-portal"})),
    );
    let marked_a = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", POSTURE_CLAIM: "development"}),
        ),
    );
    let unmarked_b = sign(
        "b-key",
        SECRET_B,
        Some("at+jwt"),
        claims(ISSUER_B, json!({"client_id": "partner-app"})),
    );
    let marked_b = sign(
        "b-key",
        SECRET_B,
        Some("at+jwt"),
        claims(
            ISSUER_B,
            json!({"client_id": "partner-app", POSTURE_CLAIM: "development"}),
        ),
    );
    let unmarked_exchanged = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({
                "client_id": "case-portal",
                ASSERTION_ISSUER_CLAIM: ASSERTION_AUTHORITY,
            }),
        ),
    );
    let marked_exchanged = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({
                "client_id": "case-portal",
                ASSERTION_ISSUER_CLAIM: ASSERTION_AUTHORITY,
                POSTURE_CLAIM: "development",
            }),
        ),
    );
    let marked_delegated = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({
                "client_id": "assistant",
                "act": {"sub": "assistant-actor"},
                POSTURE_CLAIM: "development",
            }),
        ),
    );

    // Refusing policy: every marked token is refused; every unmarked token is admitted.
    let refusing = two_entries_with_assertion_issuer()
        .await
        .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
    for (label, token) in [
        ("entry a", &marked_a),
        ("entry b", &marked_b),
        ("exchanged", &marked_exchanged),
    ] {
        let refused = refusing
            .verify(token)
            .await
            .expect_err(&format!("{label} must be refused"));
        assert!(
            matches!(refused.error, OidcError::DevelopmentAssertion),
            "{label}: {:?}",
            refused.error
        );
        assert_eq!(refused.failed_check(), FailedCheck::TaskGrantClaims);
        assert_eq!(refused.error.code(), Some(DEVELOPMENT_ASSERTION_CODE));
        assert_eq!(refused.remedy, None);
    }
    let delegated_asked = std::sync::atomic::AtomicUsize::new(0);
    let refused_delegated = refusing
        .verify_with_delegation(&marked_delegated, &|token| {
            delegated_asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            names_its_actor(token)
        })
        .await
        .expect_err("marked delegated token must be refused");
    assert!(matches!(
        refused_delegated.error,
        OidcError::DevelopmentAssertion
    ));
    assert_eq!(
        refused_delegated.failed_check(),
        FailedCheck::TaskGrantClaims
    );
    assert_eq!(
        delegated_asked.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a refused development token never reaches the delegation predicate"
    );
    for (label, token) in [
        ("entry a", &unmarked_a),
        ("entry b", &unmarked_b),
        ("exchanged", &unmarked_exchanged),
    ] {
        refusing
            .verify(token)
            .await
            .unwrap_or_else(|error| panic!("{label} unmarked token refused: {error:?}"));
    }

    // Accepting policy: marked tokens are admitted.
    let accepting = two_entries_with_assertion_issuer()
        .await
        .with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
    for (label, token) in [
        ("entry a", &marked_a),
        ("entry b", &marked_b),
        ("exchanged", &marked_exchanged),
    ] {
        accepting
            .verify(token)
            .await
            .unwrap_or_else(|error| panic!("{label} accepting policy refused: {error:?}"));
    }
    accepting
        .verify_with_delegation(&marked_delegated, &names_its_actor)
        .await
        .expect("accepting policy admits marked delegated token");

    // Without opting in: existing behavior preserved (marked tokens admitted).
    let default_set = two_entries_with_assertion_issuer().await;
    assert_eq!(default_set.peer_policy(), None);
    for (label, token) in [
        ("entry a", &marked_a),
        ("entry b", &marked_b),
        ("exchanged", &marked_exchanged),
    ] {
        default_set
            .verify(token)
            .await
            .unwrap_or_else(|error| panic!("{label} default set refused: {error:?}"));
    }
    default_set
        .verify_with_delegation(&marked_delegated, &names_its_actor)
        .await
        .expect("default set admits marked delegated token");
}

#[tokio::test]
async fn development_mark_precedes_client_and_kind_while_preserving_verified_trust_checks() {
    use crate::{ASSERTION_ISSUER_CLAIM, DEVELOPMENT_ASSERTION_CODE, POSTURE_CLAIM};
    use std::collections::{BTreeMap, HashSet};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const ASSERTION_AUTHORITY: &str = "https://idp.example.org";

    let uri_a = serve_jwks("a-key", SECRET_A).await;
    let fetcher_a = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        uri_a,
        fetcher_config(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let mut config_a = TokenVerifierConfig::access_token_profile(
        ISSUER_A,
        vec!["registry-api".to_owned()],
        vec![Algorithm::HS256],
        crate::access_token_typ_set("at+jwt"),
    )
    .with_allowed_clients(vec!["case-portal".to_owned()])
    .with_assertion_issuers(BTreeMap::from([(
        "case-portal".to_owned(),
        vec![ASSERTION_AUTHORITY.to_owned()],
    )]))
    .with_max_token_lifetime(Some(Duration::from_secs(300)));
    config_a.denied_kids = HashSet::from(["denied-key".to_owned()]);

    let build_set = |peer_policy: PeerPolicy| {
        let entry_a = IssuerEntry::new(
            "a",
            TokenVerifier::new(config_a.clone(), Arc::clone(&fetcher_a)),
            DeclaredKinds::None,
        );
        IssuerSet::new(vec![entry_a], ClaimNames::default())
            .expect("single entry")
            .with_peer_policy(peer_policy)
    };
    let refusing = build_set(PeerPolicy::RefuseDevelopmentPeer);
    let accepting = build_set(PeerPolicy::AcceptDevelopmentPeer);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();

    // Combined signed faults where signature, issuer, audience, time, type, and
    // trust checks succeed: the production development mark must win over
    // unlisted client, empty client members, and actor-kind failures.
    for (label, token) in [
        (
            "unlisted client",
            sign(
                "a-key",
                SECRET_A,
                Some("at+jwt"),
                claims(
                    ISSUER_A,
                    json!({
                        "client_id": "unlisted-client",
                        "iat": now,
                        "exp": now + 120,
                        POSTURE_CLAIM: "development",
                    }),
                ),
            ),
        ),
        (
            "empty azp",
            sign(
                "a-key",
                SECRET_A,
                Some("at+jwt"),
                claims(
                    ISSUER_A,
                    json!({
                        "azp": "",
                        "client_id": "case-portal",
                        "iat": now,
                        "exp": now + 120,
                        POSTURE_CLAIM: "development",
                    }),
                ),
            ),
        ),
        (
            "empty client_id",
            sign(
                "a-key",
                SECRET_A,
                Some("at+jwt"),
                claims(
                    ISSUER_A,
                    json!({
                        "client_id": "",
                        "iat": now,
                        "exp": now + 120,
                        POSTURE_CLAIM: "development",
                    }),
                ),
            ),
        ),
        (
            "unlisted client and malformed actor kind",
            sign(
                "a-key",
                SECRET_A,
                Some("at+jwt"),
                claims(
                    ISSUER_A,
                    json!({
                        "client_id": "unlisted-client",
                        "registry_actor_kind": "robot",
                        "iat": now,
                        "exp": now + 120,
                        POSTURE_CLAIM: "development",
                    }),
                ),
            ),
        ),
    ] {
        let refused = refusing
            .verify(&token)
            .await
            .expect_err(&format!("{label} must be refused"));
        assert!(
            matches!(refused.error, OidcError::DevelopmentAssertion),
            "{label}: expected DevelopmentAssertion, got {:?}",
            refused.error
        );
        assert_eq!(refused.failed_check(), FailedCheck::TaskGrantClaims);
        assert_eq!(refused.error.code(), Some(DEVELOPMENT_ASSERTION_CODE));
    }

    // Ordinary client enforcement stays intact when the mark does not require
    // refusal (unmarked in production, or marked under AcceptDevelopmentPeer).
    let unmarked_unlisted = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "unlisted-client", "iat": now, "exp": now + 120}),
        ),
    );
    let unmarked_empty_azp = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"azp": "", "client_id": "case-portal", "iat": now, "exp": now + 120}),
        ),
    );
    let marked_unlisted = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({
                "client_id": "unlisted-client",
                "iat": now,
                "exp": now + 120,
                POSTURE_CLAIM: "development",
            }),
        ),
    );
    for (label, set, token) in [
        (
            "unmarked unlisted in production",
            &refusing,
            &unmarked_unlisted,
        ),
        (
            "unmarked empty azp in production",
            &refusing,
            &unmarked_empty_azp,
        ),
        (
            "marked unlisted in development",
            &accepting,
            &marked_unlisted,
        ),
    ] {
        let refused = set.verify(token).await.expect_err(label);
        assert!(
            matches!(refused.error, OidcError::ClientNotAllowed),
            "{label}: expected ClientNotAllowed, got {:?}",
            refused.error
        );
        assert_eq!(refused.failed_check(), FailedCheck::TokenClient);
    }

    // Verified signature, issuer, audience, time, type, and key checks must
    // still run before the production development mark is recognized.
    let marked_bad_sig = sign(
        "a-key",
        SECRET_B,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", "iat": now, "exp": now + 120, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_wrong_issuer = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            "https://unconfigured.example.test",
            json!({"client_id": "case-portal", "iat": now, "exp": now + 120, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_wrong_audience = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"aud": "wrong-audience", "client_id": "case-portal", "iat": now, "exp": now + 120, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_expired = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", "iat": now.saturating_sub(400), "exp": now.saturating_sub(200), POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_overlong = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", "iat": now, "exp": now + 3_600, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_wrong_typ = sign(
        "a-key",
        SECRET_A,
        Some("JWT"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", "iat": now, "exp": now + 120, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_denied_kid = sign(
        "denied-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({"client_id": "case-portal", "iat": now, "exp": now + 120, POSTURE_CLAIM: "development"}),
        ),
    );
    let marked_untrusted_assertion_issuer = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(
            ISSUER_A,
            json!({
                "client_id": "case-portal",
                ASSERTION_ISSUER_CLAIM: "https://untrusted.example.invalid",
                "iat": now,
                "exp": now + 120,
                POSTURE_CLAIM: "development",
            }),
        ),
    );

    for (label, token, expected_check) in [
        (
            "bad signature",
            &marked_bad_sig,
            FailedCheck::TokenSignature,
        ),
        (
            "unconfigured issuer",
            &marked_wrong_issuer,
            FailedCheck::TokenIssuer,
        ),
        (
            "wrong audience",
            &marked_wrong_audience,
            FailedCheck::TokenAudience,
        ),
        ("expired", &marked_expired, FailedCheck::TokenTime),
        (
            "overlong lifetime",
            &marked_overlong,
            FailedCheck::TokenTime,
        ),
        ("wrong typ", &marked_wrong_typ, FailedCheck::TokenType),
        ("denied kid", &marked_denied_kid, FailedCheck::TokenKey),
    ] {
        let refused = refusing.verify(token).await.expect_err(label);
        assert!(
            !matches!(refused.error, OidcError::DevelopmentAssertion),
            "{label}: verification must precede DevelopmentAssertion"
        );
        assert_eq!(
            refused.failed_check(),
            expected_check,
            "{label}: {:?}",
            refused.error
        );
    }

    // The development mark is recognized before the assertion authority, so an
    // exchanged development token answers its specific code whether or not the
    // entry lists its authority.
    let refused = refusing
        .verify(&marked_untrusted_assertion_issuer)
        .await
        .expect_err("a marked token from an unlisted authority is refused");
    assert!(
        matches!(refused.error, OidcError::DevelopmentAssertion),
        "{:?}",
        refused.error
    );
    assert_eq!(refused.error.code(), Some(DEVELOPMENT_ASSERTION_CODE));

    // Direct TokenVerifier::verify_with_peer_policy enforces the same order on
    // the listed-client boundary too.
    let direct_verifier = TokenVerifier::new(config_a, fetcher_a);
    let direct_refused = direct_verifier
        .verify_with_peer_policy(&marked_unlisted, PeerPolicy::RefuseDevelopmentPeer)
        .await
        .expect_err("direct verifier refuses marked unlisted client");
    assert!(matches!(direct_refused, OidcError::DevelopmentAssertion));
}

#[tokio::test]
async fn verify_with_delegation_refuses_malformed_empty_or_nested_act_before_predicate() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let set = delegating_entry(DeclaredKinds::None).await;
    let raw_token = |act: Value| {
        sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            json!({
                "iss": ISSUER_A,
                "aud": "registry-api",
                "sub": "user-1",
                "client_id": "assistant",
                "exp": 4_102_444_800_i64,
                "iat": 1_700_000_000_i64,
                "scope": "records.read",
                "registry_actor_kind": "human",
                "act": act,
            }),
        )
    };

    for (label, act) in [
        ("null", Value::Null),
        ("string", json!("assistant-actor")),
        ("array", json!(["assistant-actor"])),
        ("number", json!(42)),
        ("empty object", json!({})),
        (
            "nested may_act",
            json!({"sub": "a", "may_act": {"sub": "b"}}),
        ),
        ("nested null act", json!({"sub": "a", "act": null})),
    ] {
        let token = raw_token(act);
        let calls = AtomicUsize::new(0);
        let refused = set
            .verify_with_delegation(&token, &|_| {
                calls.fetch_add(1, Ordering::SeqCst);
                true
            })
            .await
            .expect_err(label);
        assert!(
            matches!(refused.error, OidcError::DelegationNotAccepted),
            "{label}: {:?}",
            refused.error
        );
        assert_eq!(refused.failed_check(), FailedCheck::Delegation, "{label}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{label}: predicate must not run on invalid act"
        );

        let default_refused = set.verify(&token).await.expect_err(label);
        assert!(
            matches!(default_refused.error, OidcError::DelegationNotAccepted),
            "{label} (verify): {:?}",
            default_refused.error
        );
    }
}

#[tokio::test]
async fn direct_token_verifier_refuses_act_and_may_act_by_default() {
    let direct = verifier(
        ISSUER_A,
        "a-key",
        SECRET_A,
        "at+jwt",
        vec!["case-portal".to_owned()],
    )
    .await;
    let plain = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        claims(ISSUER_A, json!({})),
    );
    direct
        .verify(&plain)
        .await
        .expect("direct TokenVerifier::verify admits a non-delegated token");
    direct
        .verify_with_peer_policy(&plain, PeerPolicy::RefuseDevelopmentPeer)
        .await
        .expect("direct TokenVerifier::verify_with_peer_policy admits a non-delegated token");

    for (claim, value) in [
        ("act", json!({"sub": "assistant-actor"})),
        ("may_act", json!({"sub": "assistant-actor"})),
    ] {
        let token = sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            claims(ISSUER_A, json!({ claim: value })),
        );
        assert!(
            matches!(
                direct.verify(&token).await,
                Err(OidcError::DelegationNotAccepted)
            ),
            "TokenVerifier::verify must refuse {claim}"
        );
        assert!(
            matches!(
                direct
                    .verify_with_peer_policy(&token, PeerPolicy::RefuseDevelopmentPeer)
                    .await,
                Err(OidcError::DelegationNotAccepted)
            ),
            "TokenVerifier::verify_with_peer_policy must refuse {claim}"
        );
    }

    for confirmation in [
        json!({"jkt": "thumbprint"}),
        json!({"x5t#S256": "thumbprint"}),
    ] {
        let token = sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            claims(ISSUER_A, json!({ "cnf": confirmation })),
        );
        assert!(
            matches!(
                direct.verify(&token).await,
                Err(OidcError::SenderConstrained)
            ),
            "TokenVerifier::verify must refuse cnf"
        );
        assert!(
            matches!(
                direct
                    .verify_with_peer_policy(&token, PeerPolicy::RefuseDevelopmentPeer)
                    .await,
                Err(OidcError::SenderConstrained)
            ),
            "TokenVerifier::verify_with_peer_policy must refuse cnf"
        );
    }
}

/// [`IssuerSet::verify`] refuses `act`, `may_act` and `cnf` under either peer
/// policy, because its plain path verifies through the same public
/// [`TokenVerifier`] methods a direct caller uses.
#[tokio::test]
async fn the_plain_path_refuses_delegated_and_sender_constrained_tokens_under_any_peer_policy() {
    for peer_policy in [
        None,
        Some(PeerPolicy::AcceptDevelopmentPeer),
        Some(PeerPolicy::RefuseDevelopmentPeer),
    ] {
        let mut set = delegating_entry(DeclaredKinds::None).await;
        if let Some(peer_policy) = peer_policy {
            set = set.with_peer_policy(peer_policy);
        }
        let plain = delegated_token(json!({"act": null, "registry_actor_kind": "human"}));
        set.verify(&plain)
            .await
            .unwrap_or_else(|refused| panic!("{peer_policy:?}: {refused:?}"));
        for (claim, value, expected) in [
            (
                "act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
        ] {
            let mut extra = json!({"act": null, "registry_actor_kind": "human"});
            extra[claim] = value;
            let refused = set
                .verify(&delegated_token(extra))
                .await
                .expect_err("the plain path refuses the claim");
            assert_eq!(refused.failed_check(), expected, "{peer_policy:?} {claim}");
            assert!(
                refused.remedy.is_some_and(|remedy| remedy.contains(claim)),
                "{peer_policy:?} {claim}"
            );
        }
    }
}

/// A sender-constrained token is refused on both [`IssuerSet::verify`] and
/// [`IssuerSet::verify_with_delegation`] before the delegation predicate is
/// asked, because no product checks a proof of possession.
#[tokio::test]
async fn both_paths_refuse_a_token_that_carries_cnf() {
    let set = delegating_entry(DeclaredKinds::None).await;
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let accepting = |_: &VerifiedToken| {
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        true
    };
    for confirmation in [
        json!({"jkt": "thumbprint"}),
        json!({"x5t#S256": "thumbprint"}),
        json!({}),
    ] {
        let undelegated = sign(
            "a-key",
            SECRET_A,
            Some("at+jwt"),
            claims(
                ISSUER_A,
                json!({"client_id": "assistant", "cnf": confirmation}),
            ),
        );
        let delegated = delegated_token(json!({"cnf": confirmation}));
        for refused in [
            set.verify(&undelegated).await.unwrap_err(),
            set.verify_with_delegation(&undelegated, &accepting)
                .await
                .unwrap_err(),
            set.verify_with_delegation(&delegated, &accepting)
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(refused.error, OidcError::SenderConstrained),
                "{confirmation}: {refused:?}"
            );
            assert_eq!(refused.failed_check(), FailedCheck::SenderConstraint);
            assert!(refused.remedy.is_some_and(|remedy| remedy.contains("cnf")));
        }
    }
    // Wire-form null `cnf` is also refused without running the predicate.
    let raw_null_cnf = sign(
        "a-key",
        SECRET_A,
        Some("at+jwt"),
        json!({
            "iss": ISSUER_A,
            "aud": "registry-api",
            "sub": "user-1",
            "client_id": "assistant",
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64,
            "scope": "records.read",
            "cnf": null,
        }),
    );
    let refused = set
        .verify_with_delegation(&raw_null_cnf, &accepting)
        .await
        .unwrap_err();
    assert!(matches!(refused.error, OidcError::SenderConstrained));
    assert_eq!(refused.failed_check(), FailedCheck::SenderConstraint);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
}
