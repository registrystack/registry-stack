//! The one rule set every outbound exchange in this crate is built from.
//!
//! Credential-bearing service and token exchanges both hand a secret to a host
//! the integrator named, so both are built here rather than from rule sets that
//! could drift apart.

use std::{borrow::Cow, time::Duration};

use crate::BoundedReadError;
use url::Url;

use super::TransportKind;

/// What a caller may vary about an outbound client. Everything else is fixed by
/// [`build_client`].
#[derive(Debug, Clone, Copy)]
pub struct OutboundOptions<'a> {
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub user_agent: Option<&'a str>,
    pub trusted_root_certificates: Option<&'a [u8]>,
}

/// Build an outbound client.
///
/// A failure is fixed text naming what about the options is unusable. Each
/// caller wraps it in its own error vocabulary, because the two exchanges report
/// configuration failures to the adopter under different types.
pub fn build_client(options: OutboundOptions<'_>) -> Result<reqwest::Client, &'static str> {
    outbound_builder(options)
        .try_build()
        .map_err(|error| error.reason())
}

pub(super) fn outbound_builder(options: OutboundOptions<'_>) -> crate::OutboundClientBuilder {
    let mut builder = crate::OutboundClientBuilder::new()
        .timeout(options.request_timeout)
        .connect_timeout(options.connect_timeout);
    if let Some(user_agent) = options.user_agent {
        builder = builder.user_agent(user_agent);
    }
    if let Some(pem) = options.trusted_root_certificates {
        builder = builder.trusted_root_certificates(pem);
    }
    builder
}

/// Whether a host is on the loopback transport class: a loopback address literal
/// (IPv4 or IPv6, including an IPv4-mapped loopback) or the exact name `localhost`.
///
/// Every other name is outside the class, because a name that happens to resolve to
/// a loopback address is resolved off-host and the answer can change. The class is
/// valid in every posture. The one definition lives in [`crate::loopback`].
pub fn is_loopback_host(host: &url::Host<&str>) -> bool {
    crate::loopback::loopback_host(&host.to_string()).is_some()
}

/// Whether this URL's transport keeps a secret sent to it away from the network.
///
/// A secret in cleartext is only acceptable when it cannot leave the host: https,
/// or http to a host on the loopback transport class ([`is_loopback_host`]). The
/// client built by [`build_client`] is pinned to the loopback addresses for
/// `localhost`, so that name is never resolved off-host.
///
/// This is the credential selector with no declared transport and no private
/// range, so the rule has one definition.
pub fn transport_protects_the_credential(url: &Url) -> bool {
    crate::select::select_credential_destination(url, None, &[]).is_ok()
}

/// The service URL with userinfo, query, and fragment removed for diagnostics.
///
/// Validation refuses a base URL carrying credentials, but diagnostic rendering
/// cannot rely on having been reached only after construction.
pub fn base_url_without_userinfo(base_url: &Url) -> Cow<'_, str> {
    if base_url.username().is_empty()
        && base_url.password().is_none()
        && base_url.query().is_none()
        && base_url.fragment().is_none()
    {
        return Cow::Borrowed(base_url.as_str());
    }
    let mut stripped = base_url.clone();
    // Both setters refuse only a URL that cannot carry userinfo at all, and this
    // point is reached only for a URL that carries some, so neither can refuse
    // here. A refusal withholds the whole URL rather than rendering a credential.
    if stripped.set_username("").is_err() || stripped.set_password(None).is_err() {
        return Cow::Borrowed("<a base URL whose userinfo could not be removed>");
    }
    stripped.set_query(None);
    stripped.set_fragment(None);
    Cow::Owned(stripped.into())
}

/// Why a send failed, in the terms the caller can act on.
///
/// A connection that was never established is [`TransportKind::Connect`] even
/// when it failed by timing out, because no request was sent on it.
/// [`TransportKind::Timeout`] is a timeout that elapsed after the connection
/// was established, or the total request timeout elapsing first.
pub fn send_failure_kind(error: &reqwest::Error) -> TransportKind {
    if error.is_connect() {
        // TLS negotiation failures arrive here too, as does the connect
        // timeout. Separating them would mean reading a transport error chain
        // whose text this crate must not copy into a diagnostic.
        TransportKind::Connect
    } else if error.is_timeout() {
        TransportKind::Timeout
    } else {
        TransportKind::Exchange
    }
}

/// Why a bounded read failed, in the terms the caller can act on.
///
/// The distinction matters most for a timeout, which is the likely failure: the
/// configured total timeout runs until the body finishes, so an answer that
/// starts and stalls elapses here rather than at connection setup. No part of the
/// underlying error text is copied into the reported failure.
pub fn read_failure_kind(error: &BoundedReadError) -> TransportKind {
    match error {
        BoundedReadError::ContentLengthExceeded { .. }
        | BoundedReadError::BodyTooLarge { .. }
        | BoundedReadError::LengthOverflow => TransportKind::ResponseTooLarge,
        BoundedReadError::Transport(error) if error.is_timeout() => TransportKind::Timeout,
        // The reader's error type is open, so a variant this crate does not know
        // yet becomes the coarse exchange failure. It must never become a claim
        // about the response size, which is the one thing an adopter would act on
        // by raising their own bound.
        _ => TransportKind::Exchange,
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    use super::*;

    /// A loopback listener that never accepts, with its backlog full, so a
    /// further connection attempt is neither completed nor refused. The
    /// returned listener and streams must outlive the attempt.
    async fn unanswered_address() -> (SocketAddr, TcpListener, Vec<TcpStream>) {
        let socket = TcpSocket::new_v4().expect("a loopback socket");
        socket
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind a loopback port");
        let listener = socket.listen(1).expect("listen with the smallest backlog");
        let address = listener.local_addr().expect("the bound address");
        // Platforms round the backlog differently, so fill it until a
        // connection attempt stops completing.
        let mut held = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(address))
                .await
            {
                Ok(Ok(stream)) => held.push(stream),
                Ok(Err(error)) => panic!("the backlog refused instead of stalling: {error}"),
                Err(_) => break,
            }
            assert!(held.len() < 64, "the listen backlog never filled");
        }
        (address, listener, held)
    }

    #[test]
    fn cleartext_is_protected_only_on_loopback() {
        for raw in [
            "http://127.0.0.1/",
            "http://127.9.9.9:8080/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost:8080/",
            "http://LOCALHOST/",
            "https://example.org/",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(transport_protects_the_credential(&url), "{raw}");
        }
        for raw in [
            "http://a.localhost/",
            "http://localhost./",
            "http://10.0.0.1/",
            "http://[::ffff:10.0.0.1]/",
            "http://0.0.0.0/",
            "http://example.org/",
            "ftp://127.0.0.1/",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(!transport_protects_the_credential(&url), "{raw}");
        }
    }

    #[test]
    fn the_loopback_host_rule_accepts_numeric_loopback_and_the_exact_name_localhost() {
        for raw in [
            "http://127.0.0.1/",
            "http://127.9.9.9/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost/",
            "http://LOCALHOST/",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(is_loopback_host(&url.host().expect("host")), "{raw}");
        }
        for raw in [
            "http://a.localhost/",
            "http://localhost./",
            "http://10.0.0.1/",
            "http://[::ffff:10.0.0.1]/",
            "http://0.0.0.0/",
            "http://[fe80::1]/",
            "http://example.org/",
        ] {
            let url = Url::parse(raw).expect("url");
            assert!(!is_loopback_host(&url.host().expect("host")), "{raw}");
        }
    }

    #[tokio::test]
    async fn a_connect_timeout_is_a_connection_failure() {
        let (address, _listener, _held) = unanswered_address().await;
        let client = build_client(OutboundOptions {
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_millis(200),
            user_agent: None,
            trusted_root_certificates: None,
        })
        .expect("an outbound client");

        let error = client
            .get(format!("http://{address}/"))
            .send()
            .await
            .expect_err("a connection that never completes fails");

        assert!(error.is_connect(), "the connect timeout fired: {error:?}");
        assert_eq!(send_failure_kind(&error), TransportKind::Connect);
    }
}
