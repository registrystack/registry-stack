// SPDX-License-Identifier: Apache-2.0

use std::borrow::Cow;

use axum::http::{HeaderMap, HeaderValue};

use crate::check::session_cookie;
use crate::config::{RuntimeConfig, FLOW_COOKIE, SESSION_COOKIE};

#[derive(Clone, Copy)]
pub(crate) enum BrowserCookie {
    Session,
    SignIn,
}

impl BrowserCookie {
    fn name(self, config: &RuntimeConfig) -> Cow<'static, str> {
        let (secure, local) = match self {
            Self::Session => (SESSION_COOKIE, "registry-session"),
            Self::SignIn => (FLOW_COOKIE, "registry-signin"),
        };
        match config.cookie_namespace() {
            Some(namespace) => {
                let prefix = if config.public_origin.to_url().scheme() == "https" {
                    "__Host-"
                } else {
                    ""
                };
                Cow::Owned(format!("{prefix}{local}-{namespace}"))
            }
            None => Cow::Borrowed(secure),
        }
    }

    pub(crate) fn read<'a>(
        self,
        config: &RuntimeConfig,
        headers: &'a HeaderMap,
    ) -> Option<&'a str> {
        session_cookie(headers, self.name(config).as_ref())
    }

    pub(crate) fn set(self, config: &RuntimeConfig, value: &str, max_age: u64) -> HeaderValue {
        let name = self.name(config);
        let secure = if config.cookie_namespace().is_some()
            && config.public_origin.to_url().scheme() == "http"
        {
            ""
        } else {
            "; Secure"
        };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
        ))
        .expect("cookie names, tokens and attributes are header-safe")
    }

    pub(crate) fn clear(self, config: &RuntimeConfig) -> HeaderValue {
        self.set(config, "", 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{development, load};

    #[test]
    fn namespaced_http_cookie_has_no_host_prefix() {
        let namespace = "00000000000040008000000000000123";
        let text = format!("{}\ncookieNamespace: \"{namespace}\"\n", development());
        let config = load(&text).expect("development config with namespace");
        let name = BrowserCookie::Session.name(&config);
        assert_eq!(name, format!("registry-session-{namespace}"));
        assert!(!name.starts_with("__Host-"));
    }

    #[test]
    fn namespaced_https_cookie_gets_host_prefix() {
        let namespace = "00000000000040008000000000000123";
        let text = format!(
            "{}\ncookieNamespace: \"{namespace}\"\n",
            development().replace("http://127.0.0.1:8120", "https://preview.example.test")
        );
        let config = load(&text).expect("development config with HTTPS namespace");
        let session = BrowserCookie::Session.name(&config);
        assert_eq!(session, format!("__Host-registry-session-{namespace}"));
        let signin = BrowserCookie::SignIn.name(&config);
        assert_eq!(signin, format!("__Host-registry-signin-{namespace}"));
    }

    #[test]
    fn non_namespaced_cookie_uses_secure_constant() {
        let config = load(&development()).expect("development config without namespace");
        assert_eq!(
            BrowserCookie::Session.name(&config).as_ref(),
            SESSION_COOKIE
        );
        assert!(SESSION_COOKIE.starts_with("__Host-"));
    }
}
