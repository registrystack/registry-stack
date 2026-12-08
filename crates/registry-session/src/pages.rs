// SPDX-License-Identifier: Apache-2.0

//! The service's few static HTML pages. None carries a script or a value from
//! the issuer. Their one static style is pinned by the public listener's CSP;
//! the only request text in any page is a return path the sign-in already
//! validated, escaped.

use crate::check::percent_encode;

const PAGE_STYLE: &str = concat!(
    ":root{font-family:system-ui,-apple-system,BlinkMacSystemFont,sans-serif;color:#17243f;background:#eef3f8}",
    "*{box-sizing:border-box}",
    "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;background:linear-gradient(145deg,#edf4ff,#f7f9fc 55%,#eef7f4)}",
    "main{width:min(100%,32rem);padding:clamp(1.5rem,6vw,2.75rem);background:#fff;border:1px solid #d8e1ec;border-radius:1.25rem;box-shadow:0 1.25rem 3.5rem rgba(27,45,76,.14)}",
    "h1{margin:0 0 .75rem;font-size:clamp(1.8rem,8vw,2.4rem);line-height:1.1;letter-spacing:-.03em}",
    "p{margin:.75rem 0;color:#4f5f78;line-height:1.6}",
    ".action{display:inline-flex;justify-content:center;margin-top:.5rem;padding:.8rem 1.1rem;border-radius:.65rem;background:#174ea6;color:#fff;font-weight:700;text-decoration:none}",
    ".action:hover{background:#123e84}",
    ".action:focus-visible{outline:3px solid #8ab4f8;outline-offset:3px}",
    "code{padding:.15rem .35rem;border-radius:.3rem;background:#edf1f7;color:#263650}",
);

#[cfg(test)]
const PAGE_STYLE_SOURCE: &str = "'sha256-Uou5P4UL02WdpLrG0eixDSyRVm5p1DKM6vULXKOqg08='";

pub(crate) const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'sha256-Uou5P4UL02WdpLrG0eixDSyRVm5p1DKM6vULXKOqg08='; base-uri 'none'; frame-ancestors 'none'";

/// A closed set of reasons a sign-in did not complete, shown as a stable code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Refused,
    Unavailable,
    AuditUnavailable,
    Busy,
    RateLimited,
}

impl Failure {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Refused => "sign-in-refused",
            Self::Unavailable => "sign-in-unavailable",
            Self::AuditUnavailable => "audit-unavailable",
            Self::Busy => "busy",
            Self::RateLimited => "rate-limited",
        }
    }

    const fn heading(self) -> &'static str {
        match self {
            Self::Refused => "Sign-in did not complete",
            Self::Unavailable => "Sign-in unavailable",
            Self::AuditUnavailable => "Unavailable",
            Self::Busy => "Busy",
            Self::RateLimited => "Too many requests",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::Refused => "Sign-in could not be completed.",
            Self::Unavailable => "Sign-in is not available right now. Try again later.",
            Self::AuditUnavailable => {
                "This service cannot record what it does right now, so it does nothing. Try again later."
            }
            Self::Busy => "Too many people are signing in right now. Try again in a few minutes.",
            Self::RateLimited => "Too many requests arrived. Wait a moment and try again.",
        }
    }
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn document(title: &str, body: &str, head: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n{head}\
<title>{title}</title>\n<style>{PAGE_STYLE}</style>\n</head>\n<body>\n<main>\n{body}</main>\n</body>\n</html>\n"
    )
}

/// The page that moves the browser from the service's own origin to `path`,
/// so the session cookie travels whatever site the issuer is on.
pub fn continue_to(path: &str) -> String {
    let path = escape(path);
    document(
        "Signed in",
        &format!(
            "<h1>Signed in</h1>\n<p>Your sign-in is complete.</p>\n<p><a class=\"action\" href=\"{path}\">Continue</a></p>\n"
        ),
        &format!("<meta http-equiv=\"refresh\" content=\"0;url={path}\">\n"),
    )
}

/// The page a failed sign-in ends on. `return_to`, when the sign-in was
/// valid, lets the person start again for the same page.
pub fn failed(failure: Failure, return_to: Option<&str>) -> String {
    let retry = return_to.map_or_else(String::new, |path| {
        format!(
            "<p><a class=\"action\" href=\"/session/sign-in?return={}\">Sign in again</a></p>\n",
            percent_encode(path)
        )
    });
    document(
        failure.heading(),
        &format!(
            "<h1>{}</h1>\n<p>{}</p>\n<p>Code: <code>{}</code></p>\n{retry}",
            failure.heading(),
            failure.message(),
            failure.code()
        ),
        "",
    )
}

pub fn signed_out(return_to: Option<&str>) -> String {
    let action = return_to.map_or_else(String::new, |path| {
        format!(
            "<p>Sign in again or choose another role.</p>\n<p><a class=\"action\" href=\"/session/sign-in?return={}\">Return to service</a></p>\n",
            percent_encode(path)
        )
    });
    document(
        "Signed out",
        &format!("<h1>Signed out</h1>\n<p>You have signed out successfully.</p>\n{action}"),
        "",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_return_path_is_escaped_and_no_page_has_a_script() {
        let page = continue_to("/apply/?a=1&b=\"<x>\"");
        assert!(page.contains("/apply/?a=1&amp;b=&quot;&lt;x&gt;&quot;"));
        assert!(!page.contains("<x>"));
        for page in [
            page,
            signed_out(Some("/apply/")),
            failed(Failure::Refused, Some("/apply/")),
            failed(Failure::Busy, None),
        ] {
            assert!(!page.contains("<script"));
            assert!(page.contains(&format!("<style>{PAGE_STYLE}</style>")));
            assert!(!page.contains(" style="));
        }
    }

    #[test]
    fn a_failure_links_back_to_sign_in_only_with_a_known_return_path() {
        assert!(failed(Failure::Refused, Some("/staff/q?x=1"))
            .contains("/session/sign-in?return=%2Fstaff%2Fq%3Fx%3D1"));
        assert!(!failed(Failure::Refused, None).contains("/session/sign-in"));
        assert!(signed_out(Some("/apply/?step=1"))
            .contains("/session/sign-in?return=%2Fapply%2F%3Fstep%3D1"));
        assert!(!signed_out(None).contains("/session/sign-in"));
    }

    #[test]
    fn the_static_style_matches_the_csp_hash() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use sha2::{Digest, Sha256};

        let source = format!("'sha256-{}'", STANDARD.encode(Sha256::digest(PAGE_STYLE)));
        assert_eq!(source, PAGE_STYLE_SOURCE);
        assert!(CONTENT_SECURITY_POLICY.contains(PAGE_STYLE_SOURCE));
    }
}
