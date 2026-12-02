// SPDX-License-Identifier: Apache-2.0
//! The transport of every configured outbound destination: external reads and
//! commands, decision services and product token endpoints.
//!
//! Each carries a credential, so the shared credential selector decides the
//! transport. The Coordinator narrows it once more: plain HTTP reaches only a
//! numeric loopback address, never the name `localhost`. The DNS-pinned fetch
//! policy then follows the selected transport, never the URL's scheme.

use registry_platform_httputil::{
    loopback::loopback_address,
    select::{select_credential_destination, SelectedDestination, TransportClass},
    FetchUrlPolicy,
};
use url::{Host, Url};

/// `url` selected as a credential-bearing destination the Coordinator admits:
/// https, or plain HTTP to a numeric loopback address.
pub(crate) fn select_endpoint(url: &Url) -> Option<SelectedDestination> {
    let selected = select_credential_destination(url, None, &[]).ok()?;
    (selected.transport() == TransportClass::VerifiedTls || numeric_loopback(url))
        .then_some(selected)
}

/// Whether `url`'s host is a loopback address literal, mapped forms included.
pub(crate) fn numeric_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => loopback_address(ip.into()),
        Some(Host::Ipv6(ip)) => loopback_address(ip.into()),
        _ => false,
    }
}

/// The DNS-pinned policy a request to `selected` validates against. The
/// destinations are reviewed deployment bindings, so an institutional https
/// peer may be private; cloud metadata stays denied, and plain HTTP stays on
/// loopback.
pub(crate) fn fetch_policy(selected: &SelectedDestination) -> FetchUrlPolicy {
    match selected.transport() {
        TransportClass::VerifiedTls => FetchUrlPolicy {
            allowed_schemes: vec!["https".into()],
            allow_localhost: true,
            allow_http_private_network: false,
            allow_http_non_loopback: false,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        },
        // `select_endpoint` never selects private plain text; both plain-text
        // classes get the loopback-only policy.
        TransportClass::LoopbackPlaintext | TransportClass::PrivateNetworkPlaintext => {
            FetchUrlPolicy::https_or_loopback()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_https_or_numeric_loopback_http() {
        for admitted in [
            "https://directory.example.test/",
            "https://10.0.0.8/",
            "https://localhost/",
            "HTTPS://DIRECTORY.EXAMPLE.TEST/",
            // Link-local https is selected; the request-time policy refuses it.
            "https://169.254.1.1/",
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
        ] {
            assert!(
                select_endpoint(&admitted.parse().unwrap()).is_some(),
                "{admitted}"
            );
        }
        for refused in [
            "http://localhost:8080/",
            "http://LOCALHOST:8080/",
            "http://x.localhost/",
            "http://localhost./",
            "http://10.0.0.1/",
            "http://directory.example.test/",
            "https://user@directory.example.test/",
            "ftp://directory.example.test/",
        ] {
            assert!(
                select_endpoint(&refused.parse().unwrap()).is_none(),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_policy_follows_the_selected_transport() {
        let https = select_endpoint(&"https://10.0.0.8/".parse().unwrap()).unwrap();
        assert_eq!(
            fetch_policy(&https),
            FetchUrlPolicy {
                allowed_schemes: vec!["https".into()],
                allow_localhost: true,
                allow_http_private_network: false,
                allow_http_non_loopback: false,
                deny_private_ranges: false,
                deny_cloud_metadata: true,
            }
        );
        let loopback = select_endpoint(&"http://127.0.0.1:8080/".parse().unwrap()).unwrap();
        assert_eq!(fetch_policy(&loopback), FetchUrlPolicy::https_or_loopback());
    }
}
