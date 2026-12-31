// SPDX-License-Identifier: Apache-2.0
//! The account that Flow uses at an owner.
//!
//! An owner keeps the keys of each account apart. Asked with another account,
//! it knows no key of the first one, and its "no receipt" or "closed" says
//! nothing about the earlier request. The preparation of a request therefore
//! names its account, as a digest and never as a name or a token. Every
//! attempt compares that digest with the very token that it then uses.
use registry_flow::{Invocation, Result};
use registry_platform_httputil::client::{BearerToken, TokenProvider};
use registry_review_protocol::ContentDigest;
use serde_json::json;
use std::sync::Arc;

/// The credential of one attempt.
pub(crate) struct Caller {
    pub(crate) token: BearerToken,
    id: Option<ContentDigest>,
}

impl Caller {
    pub(crate) async fn current(source: &Arc<dyn TokenProvider>) -> Result<Self> {
        let token = source.bearer_token().await.map_err(crate::no_token)?;
        Ok(Self::of(token))
    }

    /// Issuer and subject decide. A new token, secret or certificate of the
    /// same account changes nothing.
    pub(crate) fn of(token: BearerToken) -> Self {
        let id = token
            .caller_digest()
            .map(|id| ContentDigest::for_bytes(&id));
        Self { token, id }
    }

    /// What a preparation keeps. `None` if the token names nobody.
    pub(crate) fn id(&self) -> Option<&ContentDigest> {
        self.id.as_ref()
    }

    /// Whether the request was prepared under an account that this token does
    /// not prove. A token that names nobody proves none. A preparation that
    /// names no account cannot be compared.
    pub(crate) fn changed(&self, request: &Invocation) -> bool {
        request
            .protected
            .get("prepared")
            .and_then(|prepared| prepared.get("caller"))
            .is_some_and(|saved| self.id.as_ref().is_none_or(|id| *saved != json!(id)))
    }
}

/// Tokens with an empty header and a signature that nobody checks here. Their
/// claims are `iss`, `sub` and `jti`. The first two name the same account.
#[cfg(test)]
pub(crate) mod tokens {
    use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
    use std::sync::Mutex;

    pub(crate) const FLOW: &str =
        "e30.eyJpc3MiOiJodHRwczovL2lzc3Vlci50ZXN0Iiwic3ViIjoiZmxvdyIsImp0aSI6IjEifQ.c2ln";
    pub(crate) const RENEWED: &str =
        "e30.eyJpc3MiOiJodHRwczovL2lzc3Vlci50ZXN0Iiwic3ViIjoiZmxvdyIsImp0aSI6IjIifQ.c2ln";
    pub(crate) const OTHER: &str =
        "e30.eyJpc3MiOiJodHRwczovL2lzc3Vlci50ZXN0Iiwic3ViIjoib3RoZXIiLCJqdGkiOiIxIn0.c2ln";

    /// A credential that somebody can replace while requests are open.
    pub(crate) struct Account(Mutex<&'static str>);

    impl Account {
        pub(crate) fn new(token: &'static str) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self(Mutex::new(token)))
        }

        pub(crate) fn replace(&self, token: &'static str) {
            *self.0.lock().unwrap() = token;
        }
    }

    #[async_trait::async_trait]
    impl TokenProvider for Account {
        async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
            BearerToken::new(*self.0.lock().unwrap())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{tokens::*, *};
    use serde_json::Value;

    fn caller(token: &str) -> Caller {
        Caller::of(BearerToken::new(token).unwrap())
    }

    fn request(prepared: Value) -> Invocation {
        Invocation {
            run: uuid::Uuid::from_u128(1),
            step: "send".into(),
            operation: "owner.send".into(),
            operation_key: "key".into(),
            destination: "owner".into(),
            audience: "owner".into(),
            service_role: "worker".into(),
            binding_revision: "1".into(),
            call: json!({}),
            protected: json!({"prepared":prepared}),
            deadline_seconds: None,
        }
    }

    #[test]
    fn only_another_account_changes_the_caller_of_a_request() {
        let first = caller(FLOW);
        let saved = request(json!({"caller":first.id()}));
        assert!(!first.changed(&saved));
        assert!(!caller(RENEWED).changed(&saved));
        assert!(caller(OTHER).changed(&saved));
        // Nobody can say whose token this is.
        assert!(caller("opaque").changed(&saved));
    }

    #[test]
    fn a_request_that_names_no_account_is_not_compared() {
        assert_eq!(caller("opaque").id(), None);
        for prepared in [json!({"requestDigest":"kept"}), json!({})] {
            assert!(!caller(FLOW).changed(&request(prepared.clone())));
            assert!(!caller("opaque").changed(&request(prepared)));
        }
        let mut unprepared = request(json!({}));
        unprepared.protected = json!({});
        assert!(!caller(FLOW).changed(&unprepared));
    }

    #[test]
    fn a_preparation_keeps_neither_the_account_nor_the_token() {
        let kept = json!({"caller":caller(FLOW).id()}).to_string();
        for private in ["flow", "issuer.test", FLOW] {
            assert!(!kept.contains(private));
        }
    }
}
