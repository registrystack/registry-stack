// SPDX-License-Identifier: Apache-2.0

//! The sender's one connection target, the Casework peer: the client confined
//! to its origin, the request the sender builds from scratch, and the rules a
//! peer answer meets before the browser sees it.

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use registry_platform_httputil::select::{select_credential_destination, TransportClass};
use registry_platform_httputil::{
    read_bounded, validate_response_headers, BearerToken, BoundedReadError, DestinationClient,
    DestinationClientError, OutboundClientBuilder, PeerPolicy,
};
use tokio::time::{timeout_at, Instant};
use zeroize::Zeroizing;

use super::browser::answer_traceparent;
use super::{Failure, SenderError};
use crate::config::{PeerTransport, SourcePairConfig};
use crate::wire::{SOURCE_AUTHORIZATION_HEADER, SOURCE_PROFILE_HEADER};

/// How long the sender waits for a connection to the peer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The largest answer the sender reads from the peer: 4 MiB.
const MAXIMUM_ANSWER_BYTES: u64 = 4 * 1024 * 1024;
/// The answer headers the browser receives from the peer, besides one
/// well-formed `traceparent`. Every other one, `Set-Cookie` and the session
/// answer marker included, is dropped.
const PASSED_HEADERS: [&str; 5] = [
    "content-type",
    "etag",
    "retry-after",
    "content-language",
    "registry-posture",
];
/// The trace context header a peer answer may carry to the browser.
const TRACEPARENT: &str = "traceparent";
/// The media types a peer answer with a body may have.
const ANSWER_MEDIA_TYPES: [&str; 2] = ["application/json", "application/problem+json"];

/// The Casework peer, reached through a client confined to its origin.
pub(super) struct Peer {
    client: DestinationClient,
    base: reqwest::Url,
    policy: PeerPolicy,
}

/// The reviewer's two tokens for one send, with the text the echo backstop
/// looks for. The text copies are wiped when the send ends.
pub(super) struct Pair {
    pub(super) casework: BearerToken,
    pub(super) source: BearerToken,
    echoes: [Zeroizing<String>; 2],
}

impl Pair {
    pub(super) fn new(casework: BearerToken, source: BearerToken) -> Self {
        let text = |token: &BearerToken| {
            let value = token.authorization_header_value();
            Zeroizing::new(
                value
                    .to_str()
                    .ok()
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .unwrap_or_default()
                    .to_owned(),
            )
        };
        let echoes = [text(&casework), text(&source)];
        Self {
            casework,
            source,
            echoes,
        }
    }

    /// Whether `bytes` holds either token.
    fn echoed_in(&self, bytes: &[u8]) -> bool {
        self.echoes
            .iter()
            .any(|token| !token.is_empty() && contains(bytes, token.as_bytes()))
    }

    /// Whether `body` holds either token as written, or once its JSON string
    /// escapes are decoded. The body is not parsed: a token written with
    /// escapes inside a JSON string is still the token to the page.
    fn echoed_in_body(&self, body: &[u8]) -> bool {
        self.echoed_in(body) || (body.contains(&b'\\') && self.echoed_in(&json_unescaped(body)))
    }
}

/// A copy of `bytes` with the JSON string escapes that can spell token text
/// decoded: the single-character escapes and `\uXXXX` for an ASCII character.
/// Any other `\uXXXX`, and any malformed escape, is copied as written. The
/// copy is never longer than `bytes`.
fn json_unescaped(bytes: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte != b'\\' || index + 1 == bytes.len() {
            decoded.push(byte);
            index += 1;
            continue;
        }
        let single = match bytes[index + 1] {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(single) = single {
            decoded.push(single);
            index += 2;
            continue;
        }
        let ascii = bytes
            .get(index + 2..index + 6)
            .filter(|_| bytes[index + 1] == b'u')
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .filter(|hex| hex.bytes().all(|digit| digit.is_ascii_hexdigit()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .filter(u8::is_ascii);
        if let Some(ascii) = ascii {
            decoded.push(ascii);
            index += 6;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    decoded
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// One call the sender makes, built from the matched shape.
pub(super) struct Outgoing<'a> {
    pub(super) method: &'static str,
    /// The shape's path with its identifiers, below the module's prefix.
    pub(super) relative: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) profile: &'a str,
    pub(super) copied: Vec<(HeaderName, HeaderValue)>,
    /// `Some` for a shape with a JSON body, with the browser's content type.
    pub(super) body: Option<(HeaderValue, Bytes)>,
}

impl Peer {
    /// The client for `pair`'s peer: verified TLS against `ca_bundle` only,
    /// with the built-in roots off, or plain HTTP to the numeric loopback
    /// address the file states. No redirect, proxy or retry.
    pub(super) fn new(
        pair: &SourcePairConfig,
        policy: PeerPolicy,
        ca_bundle: Option<&[u8]>,
        deadline: Duration,
    ) -> Result<Self, SenderError> {
        let base = reqwest::Url::parse(pair.peer.as_str())
            .map_err(|_| SenderError("the peer is not a URL"))?;
        let transport = match pair.peer_transport() {
            PeerTransport::VerifiedTls => TransportClass::VerifiedTls,
            PeerTransport::ControlledLoopback => TransportClass::LoopbackPlaintext,
        };
        let selected = select_credential_destination(&base, Some(transport), &[])
            .map_err(|_| SenderError("the peer is not a destination the tokens may travel to"))?;
        let mut builder = OutboundClientBuilder::new()
            .timeout(deadline)
            .connect_timeout(CONNECT_TIMEOUT)
            .destination(&selected);
        match (transport, ca_bundle) {
            (TransportClass::VerifiedTls, Some(bundle)) => {
                builder = builder.trusted_root_certificates(bundle.to_vec());
            }
            (TransportClass::VerifiedTls, None) => {
                return Err(SenderError(
                    "an https peer needs the roots caBundleRef names",
                ));
            }
            (_, Some(_)) => {
                return Err(SenderError("caBundleRef applies only to an https peer"));
            }
            (_, None) => {}
        }
        let client = builder
            .try_build()
            .map_err(|error| SenderError(error.reason()))?;
        Ok(Self {
            client,
            base,
            policy,
        })
    }

    /// Send `outgoing` with `pair` and return the answer the browser gets,
    /// or the reason it gets the sender's own problem instead.
    pub(super) async fn send(
        &self,
        outgoing: Outgoing<'_>,
        pair: &Pair,
        deadline: Instant,
    ) -> Result<Response, Failure> {
        let request = self.request(outgoing, pair, deadline)?;
        // A timeout polls its future once even past its deadline, which could
        // put the request on a pooled connection: a send out of time once its
        // request is built is refused before it goes out.
        if Instant::now() >= deadline {
            return Err(Failure::RequestTimeout);
        }
        let answer = match timeout_at(deadline, self.client.execute(request)).await {
            Err(_) => return Err(Failure::PeerTimeout),
            Ok(Err(DestinationClientError::Request(error))) if error.is_timeout() => {
                return Err(Failure::PeerTimeout);
            }
            Ok(Err(_)) => return Err(Failure::PeerFailed("peer-unreachable")),
            Ok(Ok(answer)) => answer,
        };
        let status = answer.status();
        // The sender follows no redirect and passes none on.
        if status.is_redirection() {
            return Err(Failure::PeerFailed("peer-redirect"));
        }
        // Bounded headers, and no development peer in production.
        validate_response_headers(answer.headers(), self.policy)
            .map_err(|_| Failure::PeerFailed("peer-headers"))?;
        // The sender asked for no encoding; an encoded body is one neither the
        // browser nor the echo backstop could read.
        if answer.headers().contains_key(header::CONTENT_ENCODING) {
            return Err(Failure::PeerFailed("peer-encoding"));
        }
        let headers = answer.headers().clone();
        let body = match timeout_at(deadline, read_bounded(answer, MAXIMUM_ANSWER_BYTES)).await {
            Err(_) => return Err(Failure::PeerTimeout),
            Ok(Err(BoundedReadError::Transport(error))) if error.is_timeout() => {
                return Err(Failure::PeerTimeout);
            }
            Ok(Err(
                BoundedReadError::ContentLengthExceeded { .. }
                | BoundedReadError::BodyTooLarge { .. },
            )) => return Err(Failure::PeerFailed("peer-size")),
            Ok(Err(_)) => return Err(Failure::PeerFailed("peer-read")),
            Ok(Ok(body)) => body,
        };
        if !json_or_empty(&headers, &body) {
            return Err(Failure::PeerFailed("peer-content-type"));
        }
        // A backstop: an answer that carries either token never reaches the
        // browser.
        if pair.echoed_in_body(&body)
            || headers
                .values()
                .any(|value| pair.echoed_in(value.as_bytes()))
        {
            tracing::warn!("sender.token-echo");
            return Err(Failure::Echo);
        }
        Ok(answer_of(status, &headers, body))
    }

    /// The request, built from scratch: the shape's method, the peer's base
    /// path with the shape's path and the checked query, the two bearers and
    /// the source profile, an unencoded answer asked for, and the checked
    /// browser headers. Nothing else from the browser.
    fn request(
        &self,
        outgoing: Outgoing<'_>,
        pair: &Pair,
        deadline: Instant,
    ) -> Result<reqwest::Request, Failure> {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{}", self.base.path(), &outgoing.relative[1..]));
        url.set_query(outgoing.query);
        let method = Method::from_bytes(outgoing.method.as_bytes())
            .map_err(|_| Failure::Refused("shape"))?;
        let profile =
            HeaderValue::from_str(outgoing.profile).map_err(|_| Failure::Refused("profile"))?;
        let mut request = reqwest::Request::new(method, url);
        let headers = request.headers_mut();
        for (name, value) in outgoing.copied {
            headers.insert(name, value);
        }
        headers.insert(
            header::AUTHORIZATION,
            pair.casework.authorization_header_value(),
        );
        headers.insert(
            HeaderName::from_static(SOURCE_AUTHORIZATION_HEADER),
            pair.source.authorization_header_value(),
        );
        headers.insert(HeaderName::from_static(SOURCE_PROFILE_HEADER), profile);
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        if let Some((content_type, body)) = outgoing.body {
            headers.insert(header::CONTENT_TYPE, content_type);
            *request.body_mut() = Some(reqwest::Body::from(body));
        }
        *request.timeout_mut() = Some(deadline.saturating_duration_since(Instant::now()));
        Ok(request)
    }
}

/// An answer with a body has one JSON or problem JSON content type. An empty
/// answer may have none.
fn json_or_empty(headers: &HeaderMap, body: &[u8]) -> bool {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    match (types.next(), types.next()) {
        (None, _) => body.is_empty(),
        (Some(value), None) => value.to_str().is_ok_and(|value| {
            let media = value.split(';').next().unwrap_or_default().trim();
            ANSWER_MEDIA_TYPES
                .iter()
                .any(|allowed| media.eq_ignore_ascii_case(allowed))
        }),
        _ => false,
    }
}

/// The browser's answer: the peer's status and body, only the passed
/// headers, and the peer's trace context when it sent exactly one
/// well-formed value, so the page can tell the peer's own answer apart.
fn answer_of(status: StatusCode, headers: &HeaderMap, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    for name in PASSED_HEADERS {
        for value in headers.get_all(name) {
            response
                .headers_mut()
                .append(HeaderName::from_static(name), value.clone());
        }
    }
    let mut traceparents = headers.get_all(TRACEPARENT).iter();
    if let (Some(value), None) = (traceparents.next(), traceparents.next()) {
        if answer_traceparent(value.as_bytes()) {
            response
                .headers_mut()
                .insert(HeaderName::from_static(TRACEPARENT), value.clone());
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::json_unescaped;

    #[test]
    fn json_escapes_that_can_spell_ascii_are_decoded_and_others_kept() {
        assert_eq!(
            json_unescaped(br#"a\u0062\u0043\/\"\\\n\t\b\f\r"#),
            b"abC/\"\\\n\t\x08\x0c\r"
        );
        for kept in [
            &br#"\u00e9"#[..],
            br#"\ud83d\ude00"#,
            br#"\u12"#,
            br#"\u12zz"#,
            br#"\x41"#,
            br#"end\"#,
        ] {
            assert_eq!(json_unescaped(kept), kept);
        }
    }
}
