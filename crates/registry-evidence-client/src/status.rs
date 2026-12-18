//! The status list fetch: the one link this client follows out of a verified
//! response (`status-list-profile.yaml`, `client_fetch`).
//!
//! It runs only for a credential that already passed every other check and
//! carries a status reference. The list must be an https URL on the origin of
//! the credential's `iss`, checked before any connection. One GET with
//! `Accept: application/statuslist+jwt` goes out over the client's hardened
//! transport, which follows no redirect, uses no proxy and never retries. The
//! body is read up to the policy's bound and no further. Nothing is cached.
//!
//! Every failure is an unavailable status, never an error and never valid; the
//! verifier's pure evaluation and the relying party's policy decide what it
//! means. No reason carries the URL, the token, or a response value.

use registry_evidence_verifier::status_list::{
    StatusReference, StatusUnavailable, STATUS_LIST_JWT_MEDIA_TYPE,
};
use registry_platform_httputil::{read_bounded, BoundedReadError};
use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    StatusCode,
};
use url::Url;

/// Fetch the status list a verified credential names, or say why none could
/// be obtained.
pub(crate) async fn fetch_status_list(
    http: &reqwest::Client,
    reference: &StatusReference,
    issuer: &str,
    maximum_bytes: usize,
) -> Result<Vec<u8>, StatusUnavailable> {
    let url = status_list_url(reference, issuer)?;
    fetch(http, url, maximum_bytes).await
}

/// The URL to request: the reference's `uri` only when it is an https URL on
/// the origin of `issuer`, as both this crate's URL parser and the verifier's
/// own origin rule read it, so a parser difference cannot move the request to
/// another host.
pub(crate) fn status_list_url(
    reference: &StatusReference,
    issuer: &str,
) -> Result<Url, StatusUnavailable> {
    let url = Url::parse(reference.uri()).map_err(|_| StatusUnavailable::ListOrigin)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !reference.same_origin_as(issuer)
        || !reference.same_origin_as(&url.origin().ascii_serialization())
    {
        return Err(StatusUnavailable::ListOrigin);
    }
    Ok(url)
}

/// One GET for an already approved URL, bounded as the profile requires.
async fn fetch(
    http: &reqwest::Client,
    url: Url,
    maximum_bytes: usize,
) -> Result<Vec<u8>, StatusUnavailable> {
    let response = http
        .get(url)
        .header(ACCEPT, STATUS_LIST_JWT_MEDIA_TYPE)
        .send()
        .await
        .map_err(|_| StatusUnavailable::NotFetched)?;
    // A redirect is never followed, so a 3xx arrives here and is refused
    // with every other answer that is not 200.
    if response.status() != StatusCode::OK {
        return Err(StatusUnavailable::NotFetched);
    }
    let media_type_matches = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| {
            essence
                .trim()
                .eq_ignore_ascii_case(STATUS_LIST_JWT_MEDIA_TYPE)
        });
    if !media_type_matches {
        return Err(StatusUnavailable::NotFetched);
    }
    let maximum = u64::try_from(maximum_bytes).map_err(|_| StatusUnavailable::NotFetched)?;
    read_bounded(response, maximum)
        .await
        .map_err(|error| match error {
            BoundedReadError::ContentLengthExceeded { .. }
            | BoundedReadError::BodyTooLarge { .. }
            | BoundedReadError::LengthOverflow => StatusUnavailable::TokenTooLarge,
            _ => StatusUnavailable::NotFetched,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use wiremock::{
        matchers::{any, header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    const LIST_PATH: &str = "/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";
    const TOKEN: &str = "header.payload.signature";

    fn hardened_client() -> reqwest::Client {
        crate::outbound::build_client(crate::outbound::OutboundOptions {
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            user_agent: None,
            trusted_root_certificates: None,
        })
        .expect("the hardened client builds")
    }

    fn list_response() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(TOKEN, STATUS_LIST_JWT_MEDIA_TYPE)
    }

    /// The wiremock server speaks plain HTTP on loopback, so these tests reach
    /// the request step directly. The https and origin gate in front of it is
    /// tested on its own below and runs before any connection.
    async fn fetch_from(
        server: &MockServer,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, StatusUnavailable> {
        let url = Url::parse(&format!("{}{LIST_PATH}", server.uri())).expect("URL parses");
        fetch(&hardened_client(), url, maximum_bytes).await
    }

    async fn requests(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .expect("the stub records requests")
            .len()
    }

    #[tokio::test]
    async fn one_get_with_the_status_list_media_type_reads_the_token() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(header("accept", STATUS_LIST_JWT_MEDIA_TYPE))
            .respond_with(list_response())
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            fetch_from(&server, 1024).await,
            Ok(TOKEN.as_bytes().to_vec())
        );
        assert_eq!(requests(&server).await, 1);
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed_and_is_unavailable() {
        let elsewhere = MockServer::start().await;
        Mock::given(any())
            .respond_with(list_response())
            .mount(&elsewhere)
            .await;
        let server = MockServer::start().await;
        for status in [301, 302, 303, 307, 308] {
            server.reset().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(status).insert_header(
                    "location",
                    format!("{}{LIST_PATH}", elsewhere.uri()).as_str(),
                ))
                .mount(&server)
                .await;
            assert_eq!(
                fetch_from(&server, 1024).await,
                Err(StatusUnavailable::NotFetched),
                "{status}"
            );
            assert_eq!(requests(&server).await, 1, "{status} was retried");
        }
        assert_eq!(requests(&elsewhere).await, 0, "a redirect was followed");
    }

    #[tokio::test]
    async fn a_non_200_answer_or_another_media_type_is_unavailable_without_a_retry() {
        for (name, response) in [
            ("404", ResponseTemplate::new(404)),
            ("500", ResponseTemplate::new(500)),
            ("204", ResponseTemplate::new(204)),
            (
                "JSON",
                ResponseTemplate::new(200).set_body_raw(TOKEN, "application/json"),
            ),
            (
                "plain JWT",
                ResponseTemplate::new(200).set_body_raw(TOKEN, "application/jwt"),
            ),
            (
                "plain text",
                ResponseTemplate::new(200).set_body_string(TOKEN),
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(response)
                .mount(&server)
                .await;
            assert_eq!(
                fetch_from(&server, 1024).await,
                Err(StatusUnavailable::NotFetched),
                "{name}"
            );
            assert_eq!(requests(&server).await, 1, "{name} was retried");
        }
        // Media type parameters and letter case do not change the type.
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(TOKEN, "Application/StatusList+JWT; charset=utf-8"),
            )
            .mount(&server)
            .await;
        assert_eq!(
            fetch_from(&server, 1024).await,
            Ok(TOKEN.as_bytes().to_vec())
        );
    }

    #[tokio::test]
    async fn a_body_over_the_bound_is_refused_as_too_large() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("a".repeat(4097), STATUS_LIST_JWT_MEDIA_TYPE),
            )
            .mount(&server)
            .await;
        assert_eq!(
            fetch_from(&server, 4096).await,
            Err(StatusUnavailable::TokenTooLarge)
        );
        assert_eq!(
            fetch_from(&server, 4097).await.map(|body| body.len()),
            Ok(4097)
        );
    }

    #[tokio::test]
    async fn an_unreachable_list_is_unavailable() {
        // A port nothing listens on: bind one, then release it.
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a loopback port is free");
        let url = Url::parse(&format!("http://{address}{LIST_PATH}")).expect("URL parses");
        assert_eq!(
            fetch(&hardened_client(), url, 1024).await,
            Err(StatusUnavailable::NotFetched)
        );
    }

    #[test]
    fn only_an_https_list_on_the_origin_of_iss_is_requested() {
        let reference = |uri: &str| StatusReference::new(uri, 0).expect("reference builds");
        let list = "https://evidence.example/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            status_list_url(&reference(list), "https://evidence.example").map(String::from),
            Ok(list.to_owned())
        );
        assert!(status_list_url(&reference(list), "https://EVIDENCE.example:443/").is_ok());
        for (uri, issuer) in [
            (list, "https://other.example"),
            (list, "https://evidence.example:8443"),
            (list, "http://evidence.example"),
            (list, "urn:example:provider"),
            (
                "https://evidence.example.other.example/lists/a",
                "https://evidence.example",
            ),
            (
                "https://evidence.example:8443/lists/a",
                "https://evidence.example",
            ),
        ] {
            assert_eq!(
                status_list_url(&reference(uri), issuer),
                Err(StatusUnavailable::ListOrigin),
                "{uri} under {issuer}"
            );
        }
    }

    /// The origin gate runs before any connection: a list on another origin
    /// than `iss` never reaches the network, here a listening stub that would
    /// have answered.
    #[tokio::test]
    async fn a_list_on_another_origin_is_never_requested() {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(list_response())
            .mount(&server)
            .await;
        let address = server.address();
        let reference = StatusReference::new(
            format!("https://{}:{}{LIST_PATH}", address.ip(), address.port()),
            0,
        )
        .expect("reference builds");
        assert_eq!(
            fetch_status_list(
                &hardened_client(),
                &reference,
                "https://evidence.example",
                1024
            )
            .await,
            Err(StatusUnavailable::ListOrigin)
        );
        assert_eq!(requests(&server).await, 0, "a foreign list was requested");
    }
}
