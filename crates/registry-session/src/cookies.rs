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
            Some(namespace) => Cow::Owned(format!("{local}-{namespace}")),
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
